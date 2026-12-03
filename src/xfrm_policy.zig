// XFRM policies (IPsec security policies): `ip xfrm policy`.
const std = @import("std");
const nl = @import("nl.zig");
const xfrm = @import("xfrm.zig");

const XfrmError = xfrm.XfrmError;
const BuildError = xfrm.BuildError;

// Maximum number of templates a policy carries; also the kernel's limit.
pub const max_policy_tmpls = xfrm.XFRM_MAX_DEPTH;

// Direction of a policy. The socket_* values are per-socket policies.
pub const Dir = enum(u8) {
    in = 0,
    out = 1,
    fwd = 2,
    socket_in = 3,
    socket_out = 4,
    socket_fwd = 5,
    _,

    pub fn toString(self: Dir) []const u8 {
        return switch (self) {
            .in => "dir in",
            .out => "dir out",
            .fwd => "dir fwd",
            .socket_in => "socket in",
            .socket_out => "socket out",
            .socket_fwd => "socket fwd",
            _ => "unknown",
        };
    }
};

pub const PolicyAction = enum(u8) {
    allow = 0,
    block = 1,
    _,

    pub fn toString(self: PolicyAction) []const u8 {
        return switch (self) {
            .allow => "allow",
            .block => "block",
            _ => "unknown",
        };
    }
};

// One transformation a policy requires. The kernel matches templates with
// states to find the keys and algorithms to use.
pub const XfrmPolicyTmpl = struct {
    // Address family of the tunnel endpoints; derived from dst, then src,
    // when 0, and the family of the policy's selector when neither is set.
    family: u8 = 0,
    // A template reported by the kernel always carries both addresses.
    dst: ?nl.Address = null,
    src: ?nl.Address = null,
    proto: xfrm.Proto = .any,
    mode: xfrm.Mode = .transport,
    spi: u32 = 0,
    reqid: u32 = 0,
    // Traffic may pass even when no state matches this template.
    optional: bool = false,

    // Whether two templates ask for the same transformation. An unset
    // address equals the all-zero address.
    pub fn eql(self: *const XfrmPolicyTmpl, other: *const XfrmPolicyTmpl) bool {
        return std.mem.eql(u8, &xfrm.addressToWire(self.dst), &xfrm.addressToWire(other.dst)) and
            std.mem.eql(u8, &xfrm.addressToWire(self.src), &xfrm.addressToWire(other.src)) and
            self.proto == other.proto and
            self.mode == other.mode and
            self.spi == other.spi and
            self.reqid == other.reqid and
            self.optional == other.optional;
    }
};

// An IPsec security policy: which traffic it selects and what happens to it.
pub const XfrmPolicy = struct {
    selector: xfrm.Selector = .{},
    dir: Dir = .in,
    priority: u32 = 0,
    // Identifier the kernel assigns; 0 lets it pick one on add, and makes
    // get and delete look the policy up by selector instead.
    index: u32 = 0,
    action: PolicyAction = .allow,
    // XFRM_POLICY_* flags.
    flags: u8 = 0,
    // Id of the xfrm interface the policy belongs to; 0: none.
    ifid: u32 = 0,
    mark: ?xfrm.Mark = null,
    tmpls: [max_policy_tmpls]XfrmPolicyTmpl = @splat(.{}),
    tmpl_len: u8 = 0,

    pub fn getTmpls(self: *const XfrmPolicy) []const XfrmPolicyTmpl {
        return self.tmpls[0..self.tmpl_len];
    }

    pub fn setTmpls(self: *XfrmPolicy, tmpls: []const XfrmPolicyTmpl) error{TooManyTemplates}!void {
        if (tmpls.len > max_policy_tmpls) return error.TooManyTemplates;
        @memcpy(self.tmpls[0..tmpls.len], tmpls);
        self.tmpl_len = @intCast(tmpls.len);
    }
};

// What happens to traffic of one direction that no policy matches.
pub const DefaultAction = enum(u8) {
    // When setting: leave the direction as it is.
    unspec = 0,
    block = 1,
    accept = 2,
    _,
};

// The default policy of each direction (Linux 5.15).
pub const DefaultPolicy = struct {
    in: DefaultAction = .unspec,
    fwd: DefaultAction = .unspec,
    out: DefaultAction = .unspec,
};

// xfrmPolicyAdd adds a policy.
// Equivalent to: `ip xfrm policy add $policy`
pub fn xfrmPolicyAdd(sock: *nl.NetlinkSocket, policy: *const XfrmPolicy) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWPOLICY, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildPolicyRequest(&req, policy);
    return xfrm.execute(sock, &req);
}

// xfrmPolicyUpdate replaces the policy with the same selector, direction,
// mark and ifid, or adds it when there is none.
// Equivalent to: `ip xfrm policy update $policy`
pub fn xfrmPolicyUpdate(sock: *nl.NetlinkSocket, policy: *const XfrmPolicy) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_UPDPOLICY, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildPolicyRequest(&req, policy);
    return xfrm.execute(sock, &req);
}

// xfrmPolicyDel deletes the policy identified by direction and index or,
// when the index is 0, selector, together with mark and ifid when set. The
// templates are ignored.
// Equivalent to: `ip xfrm policy del $policy`
pub fn xfrmPolicyDel(sock: *nl.NetlinkSocket, policy: *const XfrmPolicy) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_DELPOLICY, nl.NLM_F_ACK);
    try buildPolicyIdRequest(&req, policy);
    return xfrm.execute(sock, &req);
}

// xfrmPolicyGet gets the policy identified like in `xfrmPolicyDel`. Returns
// error.NotFound when there is none.
// Equivalent to: `ip xfrm policy get { SELECTOR | index INDEX } dir DIR [ mark MARK [ mask MASK ] ]`
pub fn xfrmPolicyGet(sock: *nl.NetlinkSocket, policy: *const XfrmPolicy) XfrmError!XfrmPolicy {
    // No NLM_F_ACK: the reply is the policy itself, or an error.
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETPOLICY, 0);
    try buildPolicyIdRequest(&req, policy);
    return xfrm.executeOne(sock, &req, XfrmPolicy, parsePolicyMsg);
}

// xfrmPolicyList gets the policies whose selector is of one address family
// (nl.FAMILY_ALL: all of them). The caller frees the slice.
// Equivalent to: `ip [-4|-6] xfrm policy show`
pub fn xfrmPolicyList(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) XfrmError![]XfrmPolicy {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETPOLICY, nl.NLM_F_DUMP);

    const msgs = req.executeAlloc(sock, allocator) catch |err| return xfrm.mapError(sock, err);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var policies: std.ArrayList(XfrmPolicy) = .empty;
    errdefer policies.deinit(allocator);

    for (msgs) |data| {
        const policy = parsePolicyMsg(data) orelse continue;
        if (family != nl.FAMILY_ALL and policy.selector.family != family) continue;
        try policies.append(allocator, policy);
    }
    return try policies.toOwnedSlice(allocator);
}

// xfrmPolicyFlush deletes every policy. Flushing when there is nothing to
// flush succeeds.
// Equivalent to: `ip xfrm policy flush`
pub fn xfrmPolicyFlush(sock: *nl.NetlinkSocket) XfrmError!void {
    // The request has no payload.
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_FLUSHPOLICY, nl.NLM_F_ACK);
    return xfrm.execute(sock, &req);
}

// xfrmPolicyGetDefault gets the default policy of each direction.
// Equivalent to: `ip xfrm policy getdefault`
pub fn xfrmPolicyGetDefault(sock: *nl.NetlinkSocket) XfrmError!DefaultPolicy {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETDEFAULT, 0);
    // The kernel wants the structure in the request too; its content is
    // ignored.
    buildDefaultPolicyRequest(&req, .{});
    return xfrm.executeOne(sock, &req, DefaultPolicy, parseDefaultPolicyMsg);
}

// xfrmPolicySetDefault sets the default policy of the directions that are
// not .unspec.
// Equivalent to: `ip xfrm policy setdefault DIR ACTION [ DIR ACTION ]...`
pub fn xfrmPolicySetDefault(sock: *nl.NetlinkSocket, default: DefaultPolicy) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_SETDEFAULT, nl.NLM_F_ACK);
    buildDefaultPolicyRequest(&req, default);
    return xfrm.execute(sock, &req);
}

// Fill `req` with the xfrm_userpolicy_info and attributes of an
// XFRM_MSG_NEWPOLICY or XFRM_MSG_UPDPOLICY request.
pub fn buildPolicyRequest(req: *nl.NetlinkRequest, policy: *const XfrmPolicy) BuildError!void {
    const msg = xfrm.XfrmUserpolicyInfo{
        .sel = try xfrm.selectorToWire(&policy.selector),
        .priority = policy.priority,
        .index = policy.index,
        .dir = @backingInt(policy.dir),
        .action = @backingInt(policy.action),
        .flags = policy.flags,
        // A policy does not expire by use; the time limits stay 0 (never).
        .lft = .{
            .soft_byte_limit = xfrm.XFRM_INF,
            .hard_byte_limit = xfrm.XFRM_INF,
            .soft_packet_limit = xfrm.XFRM_INF,
            .hard_packet_limit = xfrm.XFRM_INF,
        },
    };
    req.addData(std.mem.asBytes(&msg));

    if (policy.tmpl_len > 0) {
        var raw: [max_policy_tmpls]xfrm.XfrmUserTmpl = undefined;
        for (policy.getTmpls(), 0..) |*tmpl, i| {
            raw[i] = .{
                .id = .{
                    .daddr = xfrm.addressToWire(tmpl.dst),
                    .spi = std.mem.nativeToBig(u32, tmpl.spi),
                    .proto = @backingInt(tmpl.proto),
                },
                .family = try xfrm.commonFamily(tmpl.family, &.{ tmpl.dst, tmpl.src }, @intCast(msg.sel.family)),
                .saddr = xfrm.addressToWire(tmpl.src),
                .reqid = tmpl.reqid,
                .mode = @backingInt(tmpl.mode),
                .optional = @intFromBool(tmpl.optional),
                // Accept every algorithm.
                .aalgos = std.math.maxInt(u32),
                .ealgos = std.math.maxInt(u32),
                .calgos = std.math.maxInt(u32),
            };
        }
        xfrm.addAttr(req, xfrm.XFRMA_TMPL, std.mem.sliceAsBytes(raw[0..policy.tmpl_len]));
    }
    addIdentityAttrs(req, policy);
}

// Fill `req` with the xfrm_userpolicy_id and attributes of an
// XFRM_MSG_GETPOLICY or XFRM_MSG_DELPOLICY request.
pub fn buildPolicyIdRequest(req: *nl.NetlinkRequest, policy: *const XfrmPolicy) BuildError!void {
    const msg = xfrm.XfrmUserpolicyId{
        .sel = try xfrm.selectorToWire(&policy.selector),
        .index = policy.index,
        .dir = @backingInt(policy.dir),
    };
    req.addData(std.mem.asBytes(&msg));
    addIdentityAttrs(req, policy);
}

fn addIdentityAttrs(req: *nl.NetlinkRequest, policy: *const XfrmPolicy) void {
    if (policy.mark) |mark| {
        const m = xfrm.markToWire(mark);
        xfrm.addAttr(req, xfrm.XFRMA_MARK, std.mem.asBytes(&m));
    }
    if (policy.ifid != 0) xfrm.addAttr(req, xfrm.XFRMA_IF_ID, &nl.uint32Attr(policy.ifid));
}

// Fill `req` with the xfrm_userpolicy_default of an XFRM_MSG_SETDEFAULT or
// XFRM_MSG_GETDEFAULT request.
pub fn buildDefaultPolicyRequest(req: *nl.NetlinkRequest, default: DefaultPolicy) void {
    // The three-byte structure is padded to the netlink alignment.
    const msg = [4]u8{ @backingInt(default.in), @backingInt(default.fwd), @backingInt(default.out), 0 };
    req.addData(&msg);
}

// Decode an XFRM_MSG_GETDEFAULT payload. Returns null for a message too
// short to hold the structure.
pub fn parseDefaultPolicyMsg(data: []const u8) ?DefaultPolicy {
    if (data.len < @sizeOf(xfrm.XfrmUserpolicyDefault)) return null;
    const msg = nl.bytesAsValue(xfrm.XfrmUserpolicyDefault, data);
    return .{
        .in = @fromBackingInt(msg.in),
        .fwd = @fromBackingInt(msg.fwd),
        .out = @fromBackingInt(msg.out),
    };
}

// Decode an XFRM_MSG_NEWPOLICY payload (xfrm_userpolicy_info followed by
// attributes). Returns null for a message too short to hold the header.
pub fn parsePolicyMsg(data: []const u8) ?XfrmPolicy {
    if (data.len < @sizeOf(xfrm.XfrmUserpolicyInfo)) return null;
    return parsePolicyParts(data[0..@sizeOf(xfrm.XfrmUserpolicyInfo)], data[@sizeOf(xfrm.XfrmUserpolicyInfo)..]);
}

// Decode a policy from an xfrm_userpolicy_info and the attributes that
// describe it, for messages that carry the two apart. Returns null when
// `info` is too short. Malformed attributes are skipped.
pub fn parsePolicyParts(info: []const u8, attrs: []const u8) ?XfrmPolicy {
    if (info.len < @sizeOf(xfrm.XfrmUserpolicyInfo)) return null;
    const msg = nl.bytesAsValue(xfrm.XfrmUserpolicyInfo, info);

    var policy = XfrmPolicy{
        .selector = xfrm.selectorFromWire(&msg.sel),
        .dir = @fromBackingInt(msg.dir),
        .priority = msg.priority,
        .index = msg.index,
        .action = @fromBackingInt(msg.action),
        .flags = msg.flags,
    };

    var iter = nl.parseAttrs(attrs);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            xfrm.XFRMA_TMPL => {
                // Templates beyond max_policy_tmpls are dropped, like a
                // trailing partial one.
                policy.tmpl_len = 0;
                var rest = attr.data;
                while (rest.len >= @sizeOf(xfrm.XfrmUserTmpl) and policy.tmpl_len < max_policy_tmpls) {
                    const raw = nl.bytesAsValue(xfrm.XfrmUserTmpl, rest);
                    policy.tmpls[policy.tmpl_len] = .{
                        .family = std.math.cast(u8, raw.family) orelse 0,
                        .dst = xfrm.addressFromWire(raw.id.daddr, raw.family),
                        .src = xfrm.addressFromWire(raw.saddr, raw.family),
                        .proto = @fromBackingInt(raw.id.proto),
                        .mode = @fromBackingInt(raw.mode),
                        .spi = std.mem.bigToNative(u32, raw.id.spi),
                        .reqid = raw.reqid,
                        .optional = raw.optional != 0,
                    };
                    policy.tmpl_len += 1;
                    rest = rest[@sizeOf(xfrm.XfrmUserTmpl)..];
                }
            },
            xfrm.XFRMA_MARK => {
                if (attr.data.len < @sizeOf(xfrm.XfrmMark)) continue;
                const mark = nl.bytesAsValue(xfrm.XfrmMark, attr.data);
                policy.mark = .{ .value = mark.v, .mask = mark.m };
            },
            xfrm.XFRMA_IF_ID => {
                if (attr.data.len >= 4) policy.ifid = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
    return policy;
}
