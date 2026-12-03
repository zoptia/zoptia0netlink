// XFRM notifications: `ip xfrm monitor`.
const std = @import("std");
const nl = @import("nl.zig");
const xfrm = @import("xfrm.zig");
const state_mod = @import("xfrm_state.zig");
const policy_mod = @import("xfrm_policy.zig");

const XfrmState = state_mod.XfrmState;
const XfrmPolicy = policy_mod.XfrmPolicy;

// The notification groups to join. For the other XFRMNLGRP_* groups, whose
// messages are not decoded here, use `nl.NetlinkSocket.subscribe` with
// nl.NETLINK_XFRM.
pub const XfrmGroups = struct {
    // A policy needs a state that does not exist: `XfrmEvent.acquire`.
    acquire: bool = false,
    // A state or policy reached a soft or hard limit: `XfrmEvent.expire`
    // and `XfrmEvent.policy_expire`.
    expire: bool = false,
    // States were added, updated, deleted or flushed.
    sa: bool = false,
    // Policies were added, updated, deleted or flushed.
    policy: bool = false,
};

// A state reached a limit. After a hard expiry the state is gone.
pub const XfrmExpire = struct {
    state: XfrmState,
    hard: bool,
};

// A policy reached a limit. After a hard expiry the policy is gone.
pub const XfrmPolicyExpire = struct {
    policy: XfrmPolicy,
    hard: bool,
};

// The kernel asks a key manager for a state: traffic matched `policy`, one
// of whose templates no state satisfies.
pub const XfrmAcquire = struct {
    // Identity of the state to negotiate. The message does not say which
    // family these two addresses are of; they are read in the family of the
    // policy's first template, or of the selector when it has none.
    dst: ?nl.Address = null,
    src: ?nl.Address = null,
    proto: xfrm.Proto = .any,
    spi: u32 = 0,
    // The traffic that triggered the request.
    selector: xfrm.Selector = .{},
    policy: XfrmPolicy = .{},
    // Bit masks of the acceptable authentication, encryption and
    // compression algorithms.
    aalgos: u32 = 0,
    ealgos: u32 = 0,
    calgos: u32 = 0,
    // Sequence number to answer the request with.
    seq: u32 = 0,
};

pub const XfrmEvent = union(enum) {
    new_state: XfrmState,
    update_state: XfrmState,
    del_state: XfrmState,
    // Every state of this protocol (.any: every state) was flushed.
    flush_state: xfrm.Proto,
    new_policy: XfrmPolicy,
    update_policy: XfrmPolicy,
    del_policy: XfrmPolicy,
    flush_policy: void,
    expire: XfrmExpire,
    policy_expire: XfrmPolicyExpire,
    acquire: XfrmAcquire,
};

pub const MonitorOpenError = error{
    SocketOpenFailed,
    BindFailed,
    GetSockNameFailed,
    MembershipFailed,
    // No group was asked for.
    NoGroups,
};

pub const MonitorError = error{
    RecvFailed,
    // The kernel dropped notifications because the socket buffer was full.
    Overrun,
    // A datagram did not fit the receive buffer.
    MessageTruncated,
    NetlinkError,
};

fn findAttr(attrs: []const u8, attr_type: u16) ?[]const u8 {
    var iter = nl.parseAttrs(attrs);
    while (iter.next()) |attr| {
        if (attr.type_ == attr_type) return attr.data;
    }
    return null;
}

// The attributes that follow a fixed header of `hdr_len` bytes.
fn attrsAfter(data: []const u8, hdr_len: usize) []const u8 {
    const start = nl.nlmsgAlign(hdr_len);
    return if (start <= data.len) data[start..] else &.{};
}

// Decode the payload of an XFRM notification of the given message type.
// Returns null for a type that is not decoded or a message too short for
// its header.
pub fn parseXfrmEvent(msg_type: u16, data: []const u8) ?XfrmEvent {
    switch (msg_type) {
        xfrm.XFRM_MSG_NEWSA => return .{ .new_state = state_mod.parseStateMsg(data) orelse return null },
        xfrm.XFRM_MSG_UPDSA => return .{ .update_state = state_mod.parseStateMsg(data) orelse return null },
        xfrm.XFRM_MSG_DELSA => {
            // The id of the state, then the full state in XFRMA_SA with
            // its own attributes next to it.
            if (data.len < @sizeOf(xfrm.XfrmUsersaId)) return null;
            const attrs = attrsAfter(data, @sizeOf(xfrm.XfrmUsersaId));
            if (findAttr(attrs, xfrm.XFRMA_SA)) |info| {
                if (state_mod.parseStateParts(info, attrs)) |state| return .{ .del_state = state };
            }
            const id = nl.bytesAsValue(xfrm.XfrmUsersaId, data);
            return .{ .del_state = .{
                .family = std.math.cast(u8, id.family) orelse 0,
                .dst = xfrm.addressFromWire(id.daddr, id.family),
                .proto = @fromBackingInt(id.proto),
                .spi = std.mem.bigToNative(u32, id.spi),
            } };
        },
        xfrm.XFRM_MSG_FLUSHSA => {
            if (data.len < @sizeOf(xfrm.XfrmUsersaFlush)) return null;
            return .{ .flush_state = @fromBackingInt(data[0]) };
        },
        xfrm.XFRM_MSG_NEWPOLICY => return .{ .new_policy = policy_mod.parsePolicyMsg(data) orelse return null },
        xfrm.XFRM_MSG_UPDPOLICY => return .{ .update_policy = policy_mod.parsePolicyMsg(data) orelse return null },
        xfrm.XFRM_MSG_DELPOLICY => {
            // The id of the policy, then the full policy in XFRMA_POLICY
            // with its own attributes next to it.
            if (data.len < @sizeOf(xfrm.XfrmUserpolicyId)) return null;
            const attrs = attrsAfter(data, @sizeOf(xfrm.XfrmUserpolicyId));
            if (findAttr(attrs, xfrm.XFRMA_POLICY)) |info| {
                if (policy_mod.parsePolicyParts(info, attrs)) |policy| return .{ .del_policy = policy };
            }
            const id = nl.bytesAsValue(xfrm.XfrmUserpolicyId, data);
            return .{ .del_policy = .{
                .selector = xfrm.selectorFromWire(&id.sel),
                .index = id.index,
                .dir = @fromBackingInt(id.dir),
            } };
        },
        xfrm.XFRM_MSG_FLUSHPOLICY => return .flush_policy,
        xfrm.XFRM_MSG_EXPIRE => {
            if (data.len < @sizeOf(xfrm.XfrmUserExpire)) return null;
            const hard = nl.bytesAsValue(xfrm.XfrmUserExpire, data).hard;
            const state = state_mod.parseStateParts(data, attrsAfter(data, @sizeOf(xfrm.XfrmUserExpire))) orelse return null;
            return .{ .expire = .{ .state = state, .hard = hard != 0 } };
        },
        xfrm.XFRM_MSG_POLEXPIRE => {
            if (data.len < @sizeOf(xfrm.XfrmUserPolexpire)) return null;
            const hard = nl.bytesAsValue(xfrm.XfrmUserPolexpire, data).hard;
            const policy = policy_mod.parsePolicyParts(data, attrsAfter(data, @sizeOf(xfrm.XfrmUserPolexpire))) orelse return null;
            return .{ .policy_expire = .{ .policy = policy, .hard = hard != 0 } };
        },
        xfrm.XFRM_MSG_ACQUIRE => {
            if (data.len < @sizeOf(xfrm.XfrmUserAcquire)) return null;
            const msg = nl.bytesAsValue(xfrm.XfrmUserAcquire, data);
            const policy = policy_mod.parsePolicyParts(
                std.mem.asBytes(&msg.policy),
                attrsAfter(data, @sizeOf(xfrm.XfrmUserAcquire)),
            ) orelse return null;
            const family: u16 = if (policy.tmpl_len > 0) policy.tmpls[0].family else msg.sel.family;
            return .{ .acquire = .{
                .dst = xfrm.addressFromWire(msg.id.daddr, family),
                .src = xfrm.addressFromWire(msg.saddr, family),
                .proto = @fromBackingInt(msg.id.proto),
                .spi = std.mem.bigToNative(u32, msg.id.spi),
                .selector = xfrm.selectorFromWire(&msg.sel),
                .policy = policy,
                .aalgos = msg.aalgos,
                .ealgos = msg.ealgos,
                .calgos = msg.calgos,
                .seq = msg.seq,
            } };
        },
        else => return null,
    }
}

// A socket subscribed to XFRM notifications. It is about 32 KiB large (it
// holds its receive buffer) and must not be copied while in use.
pub const XfrmMonitor = struct {
    sock: nl.NetlinkSocket,
    buf: [32768]u8 = undefined,
    // The unread part of the last datagram.
    pending: nl.MessageIterator = .{ .buf = &.{} },

    pub fn open(groups: XfrmGroups) MonitorOpenError!XfrmMonitor {
        var ids: [4]u32 = undefined;
        var n: usize = 0;
        const wanted = [_]struct { bool, u32 }{
            .{ groups.acquire, xfrm.XFRMNLGRP_ACQUIRE },
            .{ groups.expire, xfrm.XFRMNLGRP_EXPIRE },
            .{ groups.sa, xfrm.XFRMNLGRP_SA },
            .{ groups.policy, xfrm.XFRMNLGRP_POLICY },
        };
        for (wanted) |w| {
            if (!w[0]) continue;
            ids[n] = w[1];
            n += 1;
        }
        if (n == 0) return error.NoGroups;

        const sock = nl.NetlinkSocket.subscribe(nl.NETLINK_XFRM, ids[0..n]) catch |err| return switch (err) {
            error.BindFailed => error.BindFailed,
            error.GetSockNameFailed => error.GetSockNameFailed,
            error.MembershipFailed => error.MembershipFailed,
            else => error.SocketOpenFailed,
        };
        return .{ .sock = sock };
    }

    pub fn close(self: *XfrmMonitor) void {
        self.sock.close();
    }

    // The socket, for use with the caller's own poll or epoll loop. When it
    // is readable, `next` does not block.
    pub fn fd(self: *const XfrmMonitor) std.os.linux.fd_t {
        return self.sock.fd;
    }

    // Block until the next notification and return it.
    pub fn next(self: *XfrmMonitor) MonitorError!XfrmEvent {
        return (try self.nextTimeout(null)).?;
    }

    // Like `next`, but gives up after `timeout_ms` milliseconds without a
    // notification and returns null. A timeout of 0 only returns what is
    // already queued. Messages that are not decoded are skipped.
    pub fn nextTimeout(self: *XfrmMonitor, timeout_ms: ?u31) MonitorError!?XfrmEvent {
        while (true) {
            while (self.pending.next()) |msg| {
                switch (msg.type_) {
                    nl.NLMSG_NOOP, nl.NLMSG_DONE => continue,
                    nl.NLMSG_ERROR => return error.NetlinkError,
                    nl.NLMSG_OVERRUN => return error.Overrun,
                    else => {},
                }
                if (parseXfrmEvent(msg.type_, msg.data)) |event| return event;
            }
            // Messages already taken from the socket are returned before the
            // timeout applies; it only bounds the wait for new ones.
            if (timeout_ms != null) {
                const readable = self.sock.waitReadable(timeout_ms) catch return error.RecvFailed;
                if (!readable) return null;
            }
            self.pending = .{ .buf = &.{} };
            const datagram = self.sock.receiveEvents(&self.buf) catch |err| switch (err) {
                error.Overrun => return error.Overrun,
                error.MessageTruncated => return error.MessageTruncated,
                else => return error.RecvFailed,
            };
            self.pending = nl.messages(datagram);
        }
    }
};
