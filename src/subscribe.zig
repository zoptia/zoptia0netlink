const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");
const link = @import("link.zig");
const addr = @import("addr.zig");
const route = @import("route.zig");
const neigh = @import("neigh.zig");

// Kernel notifications: link state changes (carrier up/down, a cable being
// plugged in), addresses, routes and neighbors appearing and disappearing.
//
//     var sub = try Subscription.open(.{ .link = true, .addr_v4 = true });
//     defer sub.close();
//     while (true) {
//         const event = sub.next() catch |err| switch (err) {
//             error.Overrun => { resync(); continue; },
//             else => return err,
//         };
//         switch (event) {
//             .link => |l| if (l.attrs.hasCarrier()) ...,
//             else => {},
//         }
//     }

pub const SubscribeError = error{
    SocketOpenFailed,
    BindFailed,
    GetSockNameFailed,
    MembershipFailed,
};

pub const NextError = error{
    // The kernel dropped notifications because the socket buffer was full.
    // The subscription keeps working, but events were lost: rebuild any
    // cached state from a fresh list call.
    Overrun,
    // A notification did not fit the receive buffer and was dropped.
    MessageTruncated,
    // The kernel reported an error on the subscription socket.
    NetlinkError,
    RecvFailed,
};

// Which notifications to receive.
pub const Groups = struct {
    // Links created, deleted or changed, including carrier and
    // administrative state.
    link: bool = false,
    addr_v4: bool = false,
    addr_v6: bool = false,
    route_v4: bool = false,
    route_v6: bool = false,
    neigh: bool = false,
    // Further `nl.RTNLGRP_*` groups; their messages arrive as `Event.other`
    // unless they carry one of the decoded message types.
    extra: []const u32 = &.{},
};

pub const LinkUpdate = struct {
    // True for RTM_DELLINK: the link is gone from the namespace.
    deleted: bool,
    // The ifi_change mask: which `flags` bits changed. The kernel sets all
    // bits for a new link and 0 when only attributes changed.
    change: u32,
    attrs: types.LinkAttrs,
};

pub const AddrUpdate = struct {
    deleted: bool,
    addr: types.Addr,
};

pub const RouteUpdate = struct {
    deleted: bool,
    route: types.Route,
};

pub const NeighUpdate = struct {
    deleted: bool,
    neigh: types.Neigh,
};

pub const Event = union(enum) {
    link: LinkUpdate,
    addr: AddrUpdate,
    route: RouteUpdate,
    neigh: NeighUpdate,
    // A message this module does not decode: one of another type, or a link
    // message of one address family, such as the bridge port state sent with
    // family AF_BRIDGE. The latter describe only part of a link, and their
    // RTM_DELLINK means that a port left its bridge, not that the link is
    // gone. `data` points into the subscription's buffer and is valid until
    // the next call to `next`.
    other: struct { type_: u16, data: []const u8 },
};

// Decode the payload of one notification. Returns null for a payload shorter
// than the fixed header of its message type.
pub fn parseEvent(msg_type: u16, data: []const u8) ?Event {
    switch (msg_type) {
        nl.RTM_NEWLINK, nl.RTM_DELLINK => {
            if (data.len < @sizeOf(nl.IfInfoMsg)) return null;
            const info = nl.bytesAsValue(nl.IfInfoMsg, data);
            if (info.family != nl.FAMILY_ALL) return .{ .other = .{ .type_ = msg_type, .data = data } };
            return .{ .link = .{
                .deleted = msg_type == nl.RTM_DELLINK,
                .change = info.change,
                .attrs = link.parseLinkMsg(data),
            } };
        },
        nl.RTM_NEWADDR, nl.RTM_DELADDR => {
            const parsed = addr.parseAddrMsg(data) orelse return null;
            return .{ .addr = .{ .deleted = msg_type == nl.RTM_DELADDR, .addr = parsed } };
        },
        nl.RTM_NEWROUTE, nl.RTM_DELROUTE => {
            if (data.len < @sizeOf(nl.RtMsg)) return null;
            return .{ .route = .{ .deleted = msg_type == nl.RTM_DELROUTE, .route = route.parseRouteMsg(data) } };
        },
        nl.RTM_NEWNEIGH, nl.RTM_DELNEIGH => {
            if (data.len < @sizeOf(nl.NdMsg)) return null;
            return .{ .neigh = .{ .deleted = msg_type == nl.RTM_DELNEIGH, .neigh = neigh.parseNeighMsg(data) } };
        },
        else => return .{ .other = .{ .type_ = msg_type, .data = data } },
    }
}

// A socket subscribed to rtnetlink notifications. It is about 32 KiB large
// (it holds its receive buffer) and must not be copied while in use.
pub const Subscription = struct {
    sock: nl.NetlinkSocket,
    buf: [32768]u8 = undefined,
    // The unread part of the last datagram.
    pending: nl.MessageIterator = .{ .buf = &.{} },

    pub fn open(groups: Groups) SubscribeError!Subscription {
        var ids: [6]u32 = undefined;
        var n: usize = 0;
        const wanted = [_]struct { bool, u32 }{
            .{ groups.link, nl.RTNLGRP_LINK },
            .{ groups.addr_v4, nl.RTNLGRP_IPV4_IFADDR },
            .{ groups.addr_v6, nl.RTNLGRP_IPV6_IFADDR },
            .{ groups.route_v4, nl.RTNLGRP_IPV4_ROUTE },
            .{ groups.route_v6, nl.RTNLGRP_IPV6_ROUTE },
            .{ groups.neigh, nl.RTNLGRP_NEIGH },
        };
        for (wanted) |w| {
            if (!w[0]) continue;
            ids[n] = w[1];
            n += 1;
        }
        var sock = nl.NetlinkSocket.subscribe(nl.NETLINK_ROUTE, ids[0..n]) catch |err| return mapOpenError(err);
        errdefer sock.close();
        for (groups.extra) |group| sock.addMembership(group) catch |err| return mapOpenError(err);
        return .{ .sock = sock };
    }

    fn mapOpenError(err: anyerror) SubscribeError {
        return switch (err) {
            error.BindFailed => error.BindFailed,
            error.GetSockNameFailed => error.GetSockNameFailed,
            error.MembershipFailed => error.MembershipFailed,
            else => error.SocketOpenFailed,
        };
    }

    pub fn close(self: *Subscription) void {
        self.sock.close();
    }

    // The socket, for use with the caller's own poll or epoll loop. When it
    // is readable, `next` does not block.
    pub fn fd(self: *const Subscription) std.os.linux.fd_t {
        return self.sock.fd;
    }

    // Block until the next notification and return it.
    pub fn next(self: *Subscription) NextError!Event {
        return (try self.nextTimeout(null)).?;
    }

    // Like `next`, but gives up after `timeout_ms` milliseconds without a
    // notification and returns null. A timeout of 0 only returns what is
    // already queued.
    pub fn nextTimeout(self: *Subscription, timeout_ms: ?u31) NextError!?Event {
        while (true) {
            while (self.pending.next()) |msg| {
                switch (msg.type_) {
                    nl.NLMSG_NOOP, nl.NLMSG_DONE => continue,
                    nl.NLMSG_ERROR => return error.NetlinkError,
                    nl.NLMSG_OVERRUN => return error.Overrun,
                    else => {},
                }
                if (parseEvent(msg.type_, msg.data)) |event| return event;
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
