const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const types = @import("types.zig");
const link = @import("link.zig");
const netns = @import("netns.zig");
const sockopt = @import("sockopt.zig");

fn isRoot() bool {
    return linux.getuid() == 0;
}

// The whole request as it goes on the wire, with sequence number and port id
// left at zero.
fn wire(req: *nl.NetlinkRequest, buf: []u8) []u8 {
    return buf[0..req.serialize(buf)];
}

// --- Namespace ids: wire format ---------------------------------------------

test "netns constants and rtgenmsg layout" {
    try testing.expectEqual(@as(usize, 1), @sizeOf(netns.RtGenMsg));
    try testing.expectEqual(@as(u16, 88), netns.RTM_NEWNSID);
    try testing.expectEqual(@as(u16, 89), netns.RTM_DELNSID);
    try testing.expectEqual(@as(u16, 90), netns.RTM_GETNSID);
    try testing.expectEqual(@as(u32, 28), netns.RTNLGRP_NSID);
    try testing.expectEqual(@as(u16, 1), netns.NETNSA_NSID);
    try testing.expectEqual(@as(u16, 2), netns.NETNSA_PID);
    try testing.expectEqual(@as(u16, 3), netns.NETNSA_FD);
    try testing.expectEqual(@as(u16, 4), netns.NETNSA_TARGET_NSID);
    try testing.expectEqual(@as(u16, 5), netns.NETNSA_CURRENT_NSID);
    try testing.expectEqual(@as(i32, -1), netns.NETNSA_NSID_NOT_ASSIGNED);
}

test "get nsid request by pid: exact bytes" {
    var req = nl.NetlinkRequest.init(netns.RTM_GETNSID, 0);
    netns.buildGetNsIdRequest(&req, .{ .pid = 0x01020304 });
    var buf: [64]u8 = undefined;
    const expected = [_]u8{
        28, 0, 0, 0, // nlmsg_len
        90, 0, // RTM_GETNSID
        0x01, 0, // NLM_F_REQUEST
        0, 0, 0, 0, // seq
        0, 0, 0, 0, // pid
        0, 0, 0, 0, // rtgenmsg, padded
        8,    0,    2,    0, // NETNSA_PID
        0x04, 0x03, 0x02, 0x01,
    };
    if (comptime @import("builtin").target.cpu.arch.endian() != .little) return error.SkipZigTest;
    try testing.expectEqualSlices(u8, &expected, wire(&req, &buf));
}

test "get nsid request by fd: exact bytes" {
    var req = nl.NetlinkRequest.init(netns.RTM_GETNSID, 0);
    netns.buildGetNsIdRequest(&req, .{ .fd = 7 });
    const expected = [_]u8{
        0, 0, 0, 0, // rtgenmsg, padded
        8, 0, 3, 0, // NETNSA_FD
        7, 0, 0, 0,
    };
    if (comptime @import("builtin").target.cpu.arch.endian() != .little) return error.SkipZigTest;
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
    try testing.expect(!req.overflowed);
}

test "set nsid request: exact bytes" {
    var req = nl.NetlinkRequest.init(netns.RTM_NEWNSID, nl.NLM_F_ACK);
    netns.buildSetNsIdRequest(&req, .{ .fd = 9 }, 0x12345678);
    var buf: [64]u8 = undefined;
    const expected = [_]u8{
        36, 0, 0, 0, // nlmsg_len
        88, 0, // RTM_NEWNSID
        0x05, 0, // NLM_F_REQUEST | NLM_F_ACK
        0, 0, 0, 0, // seq
        0, 0, 0, 0, // pid
        0, 0, 0, 0, // rtgenmsg, padded
        8, 0, 3, 0, // NETNSA_FD
        9, 0, 0, 0,
        8,    0,    1,    0, // NETNSA_NSID
        0x78, 0x56, 0x34, 0x12,
    };
    if (comptime @import("builtin").target.cpu.arch.endian() != .little) return error.SkipZigTest;
    try testing.expectEqualSlices(u8, &expected, wire(&req, &buf));
}

test "set nsid request by pid with a kernel-chosen id" {
    var req = nl.NetlinkRequest.init(netns.RTM_NEWNSID, nl.NLM_F_ACK);
    netns.buildSetNsIdRequest(&req, .{ .pid = 1234 }, netns.NETNSA_NSID_NOT_ASSIGNED);
    const data = req.data_buf[0..req.data_len];
    try testing.expectEqual(@as(usize, 20), data.len);

    var iter = nl.parseAttrs(data[4..]);
    const target = iter.next().?;
    try testing.expectEqual(netns.NETNSA_PID, target.type_);
    try testing.expectEqual(@as(u32, 1234), nl.readUint32(target.data));
    const nsid = iter.next().?;
    try testing.expectEqual(netns.NETNSA_NSID, nsid.type_);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 0xff, 0xff }, nsid.data);
    try testing.expect(iter.next() == null);
}

fn putAttr(buf: []u8, at: *usize, attr_type: u16, data: []const u8) void {
    const len: u16 = @intCast(4 + data.len);
    std.mem.writeInt(u16, buf[at.*..][0..2], len, .native);
    std.mem.writeInt(u16, buf[at.* + 2 ..][0..2], attr_type, .native);
    @memcpy(buf[at.* + 4 ..][0..data.len], data);
    const aligned = (len + 3) & ~@as(usize, 3);
    @memset(buf[at.* + len .. at.* + aligned], 0);
    at.* += aligned;
}

test "parse nsid message" {
    var buf: [64]u8 = @splat(0);
    var at: usize = 4;
    putAttr(&buf, &at, netns.NETNSA_NSID, &nl.uint32Attr(42));
    try testing.expectEqual(@as(?i32, 42), netns.parseNsIdMsg(buf[0..at]));

    // A namespace without an id.
    at = 4;
    putAttr(&buf, &at, netns.NETNSA_NSID, &.{ 0xff, 0xff, 0xff, 0xff });
    try testing.expectEqual(@as(?i32, -1), netns.parseNsIdMsg(buf[0..at]));

    // The id is found behind other attributes; the current-namespace id is
    // not mistaken for it.
    at = 4;
    putAttr(&buf, &at, netns.NETNSA_CURRENT_NSID, &nl.uint32Attr(5));
    putAttr(&buf, &at, netns.NETNSA_PID, &nl.uint32Attr(1));
    putAttr(&buf, &at, netns.NETNSA_NSID, &nl.uint32Attr(7));
    try testing.expectEqual(@as(?i32, 7), netns.parseNsIdMsg(buf[0..at]));
}

test "parse nsid message: malformed input" {
    var buf: [64]u8 = @splat(0);

    try testing.expect(netns.parseNsIdMsg(&.{}) == null);
    // Shorter than the padded header.
    try testing.expect(netns.parseNsIdMsg(buf[0..3]) == null);
    // Header only.
    try testing.expect(netns.parseNsIdMsg(buf[0..4]) == null);

    // No NETNSA_NSID among the attributes.
    var at: usize = 4;
    putAttr(&buf, &at, netns.NETNSA_FD, &nl.uint32Attr(3));
    try testing.expect(netns.parseNsIdMsg(buf[0..at]) == null);

    // An id attribute with a payload that is too short.
    at = 4;
    putAttr(&buf, &at, netns.NETNSA_NSID, &.{ 1, 2 });
    try testing.expect(netns.parseNsIdMsg(buf[0..at]) == null);

    // An attribute cut off by the end of the message.
    at = 4;
    putAttr(&buf, &at, netns.NETNSA_NSID, &nl.uint32Attr(42));
    try testing.expect(netns.parseNsIdMsg(buf[0 .. at - 1]) == null);
    try testing.expect(netns.parseNsIdMsg(buf[0..6]) == null);
}

// --- Namespace handles: no privilege needed ---------------------------------

test "namespace paths are validated" {
    try testing.expectError(error.InvalidPath, netns.openByName(""));
    try testing.expectError(error.InvalidPath, netns.openByName("a/b"));
    try testing.expectError(error.InvalidPath, netns.openByName("../proc/self/ns/net"));
    try testing.expectError(error.InvalidPath, netns.openByName("a\x00b"));
    try testing.expectError(error.InvalidPath, netns.openByName(&@as([4090]u8, @splat('x'))));
    try testing.expectError(error.InvalidPath, netns.openByPath(""));
    try testing.expectError(error.InvalidPath, netns.openByPath("/proc/self\x00/ns/net"));
    try testing.expectError(error.InvalidPath, netns.openByPath(&@as([4096]u8, @splat('/'))));
    try testing.expectError(error.NotFound, netns.openByPath("/proc/self/ns/no-such-namespace"));
    try testing.expectError(error.NotFound, netns.openByName("zt-no-such-namespace"));
    // Pid 0 is never a process.
    try testing.expectError(error.NotFound, netns.openByPid(0));
}

test "identity comparison" {
    const a = netns.Identity{ .dev_major = 0, .dev_minor = 4, .ino = 4026531840 };
    try testing.expect(a.eql(a));
    try testing.expect(!a.eql(.{ .dev_major = 0, .dev_minor = 4, .ino = 4026531841 }));
    try testing.expect(!a.eql(.{ .dev_major = 0, .dev_minor = 5, .ino = 4026531840 }));
    try testing.expect(!a.eql(.{ .dev_major = 1, .dev_minor = 4, .ino = 4026531840 }));
}

test "kernel: the current namespace can be opened in several ways" {
    const current = netns.openCurrent() catch return error.SkipZigTest;
    defer netns.close(current);
    const by_pid = try netns.openByPid(linux.getpid());
    defer netns.close(by_pid);
    const by_path = try netns.openByPath("/proc/self/ns/net");
    defer netns.close(by_path);

    try testing.expect(try netns.same(current, by_pid));
    try testing.expect(try netns.same(current, by_path));
    try testing.expect(try netns.isCurrent(by_pid));
    try testing.expect((try netns.identity(current)).ino != 0);

    // The handles are close-on-exec.
    const flags = linux.fcntl(current, linux.F.GETFD, 0);
    try testing.expect(flags & linux.FD_CLOEXEC != 0);

    // A different kind of namespace is a different namespace.
    const mnt = try netns.openByPath("/proc/self/ns/mnt");
    defer netns.close(mnt);
    try testing.expect(!try netns.same(current, mnt));
    try testing.expect(!try netns.isCurrent(mnt));
}

test "kernel: entering something that is not a network namespace fails" {
    try testing.expectError(error.NotANamespace, netns.enter(-1));
    try testing.expectError(error.NotANamespace, netns.identity(-1));

    const file = netns.openByPath("/proc/self/status") catch return error.SkipZigTest;
    defer netns.close(file);
    try testing.expectError(error.NotANamespace, netns.enter(file));
    try testing.expectError(error.NotANamespace, netns.Switch.enter(file));
    try testing.expectError(error.NotANamespace, netns.openSocketAt(file, nl.NETLINK_ROUTE));

    // A mount namespace handle cannot be entered as a network namespace.
    const mnt = try netns.openByPath("/proc/self/ns/mnt");
    defer netns.close(mnt);
    try testing.expectError(error.NotANamespace, netns.enter(mnt));
}

test "kernel: a failed switch back is reported as such" {
    // A handle that cannot be entered stands in for a lost namespace.
    const file = netns.openByPath("/proc/self/status") catch return error.SkipZigTest;
    var sw = netns.Switch{ .original = file };
    try testing.expectError(error.NamespaceRestoreFailed, sw.restore());
    // The handle is kept for another attempt.
    try testing.expectEqual(file, sw.original);
    netns.close(file);

    var closed = netns.Switch{ .original = -1 };
    try closed.restore();
}

test "kernel: switching and creating namespaces needs privilege" {
    if (isRoot()) return error.SkipZigTest;
    const current = netns.openCurrent() catch return error.SkipZigTest;
    defer netns.close(current);

    try testing.expectError(error.PermissionDenied, netns.enter(current));
    try testing.expectError(error.PermissionDenied, netns.Switch.enter(current));
    try testing.expectError(error.PermissionDenied, netns.openSocketAt(current, nl.NETLINK_ROUTE));
    try testing.expectError(error.PermissionDenied, netns.unshare());
    try testing.expectError(error.PermissionDenied, netns.create());
    try testing.expect(try netns.isCurrent(current));
}

test "kernel: nsid of the current namespace" {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    defer sock.close();
    const current = try netns.openCurrent();
    defer netns.close(current);

    // A namespace normally has no id for itself, but one may have been
    // assigned; both lookups must agree.
    const by_fd = try netns.getNetNsIdByFd(&sock, current);
    const by_pid = try netns.getNetNsIdByPid(&sock, @intCast(linux.gettid()));
    try testing.expect(by_fd >= -1);
    try testing.expectEqual(by_fd, by_pid);

    try testing.expectError(error.NetlinkError, netns.getNetNsIdByFd(&sock, -1));
    try testing.expectEqual(@as(u32, @backingInt(linux.E.BADF)), sock.last_errno);

    // A file that is not a namespace.
    const file = try netns.openByPath("/proc/self/status");
    defer netns.close(file);
    try testing.expectError(error.NetlinkError, netns.getNetNsIdByFd(&sock, file));
    try testing.expectEqual(@as(u32, @backingInt(linux.E.INVAL)), sock.last_errno);

    if (!isRoot()) {
        try testing.expectError(error.NetlinkError, netns.setNetNsIdByFd(&sock, current, 12345));
        try testing.expectEqual(@as(u32, @backingInt(linux.E.PERM)), sock.last_errno);
        try testing.expectEqual(by_fd, try netns.getNetNsIdByFd(&sock, current));
    }
}

// --- Socket options ---------------------------------------------------------

fn putCmsg(buf: []u8, at: *usize, level: i32, cmsg_type: i32, data: []const u8) void {
    const header_len = std.mem.alignForward(usize, @sizeOf(linux.cmsghdr), @alignOf(linux.cmsghdr));
    const hdr = linux.cmsghdr{ .len = header_len + data.len, .level = level, .type = cmsg_type };
    @memcpy(buf[at.*..][0..@sizeOf(linux.cmsghdr)], std.mem.asBytes(&hdr));
    @memcpy(buf[at.* + header_len ..][0..data.len], data);
    at.* += std.mem.alignForward(usize, header_len + data.len, @alignOf(linux.cmsghdr));
}

test "socket option constants" {
    try testing.expectEqual(@as(u32, 3), sockopt.NETLINK_PKTINFO);
    try testing.expectEqual(@as(u32, 4), sockopt.NETLINK_BROADCAST_ERROR);
    try testing.expectEqual(@as(u32, 5), sockopt.NETLINK_NO_ENOBUFS);
    try testing.expectEqual(@as(u32, 8), sockopt.NETLINK_LISTEN_ALL_NSID);
    try testing.expectEqual(@as(u32, 9), sockopt.NETLINK_LIST_MEMBERSHIPS);
    try testing.expectEqual(@as(u32, 10), sockopt.NETLINK_CAP_ACK);
    try testing.expectEqual(@as(u32, 11), nl.NETLINK_EXT_ACK);
    try testing.expectEqual(@as(u32, 12), nl.NETLINK_GET_STRICT_CHK);
}

test "nsid control message parsing" {
    var buf: [128]u8 = @splat(0);

    var at: usize = 0;
    putCmsg(&buf, &at, linux.SOL.NETLINK, 8, &nl.uint32Attr(77));
    try testing.expectEqual(@as(?i32, 77), sockopt.parseNsidControl(buf[0..at]));
    // Cut anywhere, the message no longer yields an id.
    for (0..at - 4) |len| try testing.expect(sockopt.parseNsidControl(buf[0..len]) == null);

    // Found behind an unrelated control message.
    at = 0;
    putCmsg(&buf, &at, linux.SOL.SOCKET, 29, &@as([16]u8, @splat(0xaa)));
    putCmsg(&buf, &at, linux.SOL.NETLINK, sockopt.NETLINK_PKTINFO, &nl.uint32Attr(3));
    putCmsg(&buf, &at, linux.SOL.NETLINK, 8, &.{ 0xff, 0xff, 0xff, 0xff });
    try testing.expectEqual(@as(?i32, -1), sockopt.parseNsidControl(buf[0..at]));

    // Only unrelated control messages.
    at = 0;
    putCmsg(&buf, &at, linux.SOL.SOCKET, 8, &nl.uint32Attr(77));
    putCmsg(&buf, &at, linux.SOL.NETLINK, sockopt.NETLINK_PKTINFO, &nl.uint32Attr(77));
    try testing.expect(sockopt.parseNsidControl(buf[0..at]) == null);

    // A payload too short for an id.
    at = 0;
    putCmsg(&buf, &at, linux.SOL.NETLINK, 8, &.{ 1, 2 });
    try testing.expect(sockopt.parseNsidControl(buf[0..at]) == null);

    // A header whose length is smaller than a header, or runs past the end.
    at = 0;
    putCmsg(&buf, &at, linux.SOL.NETLINK, 8, &nl.uint32Attr(77));
    std.mem.writeInt(usize, buf[0..@sizeOf(usize)], 3, .native);
    try testing.expect(sockopt.parseNsidControl(buf[0..at]) == null);
    std.mem.writeInt(usize, buf[0..@sizeOf(usize)], 4096, .native);
    try testing.expect(sockopt.parseNsidControl(buf[0..at]) == null);
}

test "kernel: socket timeouts" {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    defer sock.close();

    try testing.expectEqual(sockopt.Timeouts{ .send_us = 0, .receive_us = 0 }, try sockopt.getSocketTimeouts(&sock));

    const timeout = 2 * std.time.us_per_s + 8 * std.time.us_per_ms;
    try sockopt.setSocketTimeout(&sock, timeout);
    try testing.expectEqual(sockopt.Timeouts{ .send_us = timeout, .receive_us = timeout }, try sockopt.getSocketTimeouts(&sock));

    try sockopt.setReceiveTimeout(&sock, 0);
    try testing.expectEqual(sockopt.Timeouts{ .send_us = timeout, .receive_us = 0 }, try sockopt.getSocketTimeouts(&sock));
    try sockopt.setSendTimeout(&sock, 1);
    try sockopt.setReceiveTimeout(&sock, 3 * std.time.us_per_s);
    const mixed = try sockopt.getSocketTimeouts(&sock);
    // The kernel rounds a timeout up to its timer tick.
    try testing.expect(mixed.send_us >= 1 and mixed.send_us <= 10 * std.time.us_per_ms);
    try testing.expectEqual(@as(u64, 3 * std.time.us_per_s), mixed.receive_us);

    // Requests still work with timeouts in place.
    const links = try link.linkList(&sock, testing.allocator);
    testing.allocator.free(links);
}

test "kernel: a receive timeout ends a wait for notifications" {
    var sock = nl.NetlinkSocket.subscribe(nl.NETLINK_ROUTE, &.{netns.RTNLGRP_NSID}) catch return error.SkipZigTest;
    defer sock.close();
    try sockopt.setReceiveTimeout(&sock, 20 * std.time.us_per_ms);

    var buf: [4096]u8 = undefined;
    try testing.expectError(error.WouldBlock, sock.receiveEvents(&buf));
    try testing.expectError(error.WouldBlock, sockopt.receiveEventsNsid(&sock, &buf));
}

test "kernel: receive buffer size" {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    defer sock.close();

    try sockopt.setReceiveBufferSize(&sock, 65536, false);
    const size = try sockopt.getReceiveBufferSize(&sock);
    try testing.expect(size >= 65536 and size <= 2 * 65536);

    try sockopt.setReceiveBufferSize(&sock, 16384, false);
    try testing.expectEqual(@as(u32, 2 * 16384), try sockopt.getReceiveBufferSize(&sock));

    try testing.expectError(error.InvalidValue, sockopt.setReceiveBufferSize(&sock, 0x8000_0000, false));

    if (isRoot()) {
        // FORCE goes beyond rmem_max.
        const big: u32 = 64 << 20;
        try sockopt.setReceiveBufferSize(&sock, big, true);
        try testing.expectEqual(2 * big, try sockopt.getReceiveBufferSize(&sock));
    } else {
        try testing.expectError(error.PermissionDenied, sockopt.setReceiveBufferSize(&sock, 65536, true));
        try testing.expectEqual(@as(u32, 2 * 16384), try sockopt.getReceiveBufferSize(&sock));
    }
}

test "kernel: netlink option switches" {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    defer sock.close();

    // Opening a socket turns extended acks and strict checking on.
    try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&sock, nl.NETLINK_EXT_ACK));
    try sockopt.setExtAck(&sock, false);
    try testing.expectEqual(@as(u32, 0), try sockopt.getNetlinkOption(&sock, nl.NETLINK_EXT_ACK));
    try sockopt.setExtAck(&sock, true);
    try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&sock, nl.NETLINK_EXT_ACK));

    if (sock.strict_check) {
        try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&sock, nl.NETLINK_GET_STRICT_CHK));
        try sockopt.setStrictCheck(&sock, false);
        try testing.expect(!sock.strict_check);
        try testing.expectEqual(@as(u32, 0), try sockopt.getNetlinkOption(&sock, nl.NETLINK_GET_STRICT_CHK));
        try sockopt.setStrictCheck(&sock, true);
        try testing.expect(sock.strict_check);
        try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&sock, nl.NETLINK_GET_STRICT_CHK));
    }

    try testing.expectEqual(@as(u32, 0), try sockopt.getNetlinkOption(&sock, sockopt.NETLINK_CAP_ACK));
    try sockopt.setCapAck(&sock, true);
    try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&sock, sockopt.NETLINK_CAP_ACK));

    try testing.expectEqual(@as(u32, 0), try sockopt.getNetlinkOption(&sock, sockopt.NETLINK_NO_ENOBUFS));
    try sockopt.setNoEnobufs(&sock, true);
    try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&sock, sockopt.NETLINK_NO_ENOBUFS));
    try sockopt.setNoEnobufs(&sock, false);
    try testing.expectEqual(@as(u32, 0), try sockopt.getNetlinkOption(&sock, sockopt.NETLINK_NO_ENOBUFS));

    try sockopt.setNetlinkOption(&sock, sockopt.NETLINK_BROADCAST_ERROR, 1);
    try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&sock, sockopt.NETLINK_BROADCAST_ERROR));

    try testing.expectError(error.UnsupportedOption, sockopt.setNetlinkOption(&sock, 9999, 1));
    try testing.expectError(error.UnsupportedOption, sockopt.getNetlinkOption(&sock, 9999));

    // A failed request still reports the kernel's errno with capped acks.
    try testing.expectError(error.NetlinkError, netns.getNetNsIdByFd(&sock, -1));
    try testing.expectEqual(@as(u32, @backingInt(linux.E.BADF)), sock.last_errno);
}

test "kernel: listening to all namespaces needs privilege" {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    defer sock.close();
    if (isRoot()) {
        try sockopt.setListenAllNsid(&sock, true);
        try sockopt.setListenAllNsid(&sock, false);
    } else {
        try testing.expectError(error.PermissionDenied, sockopt.setListenAllNsid(&sock, true));
    }
}

test "kernel: socket protocol and family support" {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    defer sock.close();
    try testing.expectEqual(nl.NETLINK_ROUTE, try sockopt.socketProtocol(&sock));
    try testing.expect(sockopt.socketSupportsFamily(&sock, nl.NETLINK_ROUTE));
    try testing.expect(!sockopt.socketSupportsFamily(&sock, nl.NETLINK_GENERIC));

    if (nl.NetlinkSocket.open(nl.NETLINK_GENERIC)) |opened| {
        var genl = opened;
        defer genl.close();
        try testing.expectEqual(nl.NETLINK_GENERIC, try sockopt.socketProtocol(&genl));
    } else |_| {}

    try testing.expect(sockopt.supportsNetlinkFamily(nl.NETLINK_ROUTE));
    // Netlink has 32 protocol slots; number 1 was never assigned.
    try testing.expect(!sockopt.supportsNetlinkFamily(1));
    try testing.expect(!sockopt.supportsNetlinkFamily(32));
}

test "kernel: options on a closed socket" {
    var sock = nl.NetlinkSocket.open(nl.NETLINK_ROUTE) catch return error.SkipZigTest;
    sock.close();
    try testing.expectError(error.BadSocket, sockopt.setExtAck(&sock, true));
    try testing.expectError(error.BadSocket, sockopt.getReceiveBufferSize(&sock));
    try testing.expectError(error.BadSocket, sockopt.setSocketTimeout(&sock, 1000));
    try testing.expectError(error.BadSocket, sockopt.getSocketTimeouts(&sock));
    try testing.expect(!sockopt.socketSupportsFamily(&sock, nl.NETLINK_ROUTE));

    // A file that is not a socket.
    const file = try netns.openByPath("/proc/self/status");
    defer netns.close(file);
    var not_socket = nl.NetlinkSocket{ .fd = file, .sa = .{ .pid = 0, .groups = 0 } };
    try testing.expectError(error.BadSocket, sockopt.setStrictCheck(&not_socket, true));
    try testing.expect(!not_socket.strict_check);
}

// --- Integration: needs root ------------------------------------------------

// Fallback devices some tunnel modules create in every new namespace.
const fallback_devices = [_][]const u8{
    "tunl0",   "sit0",    "ip6tnl0", "gre0",     "gretap0",
    "erspan0", "ip6gre0", "ip_vti0", "ip6_vti0", "teql0",
    "bond0",   "dummy0",
};

fn isFallbackDevice(name: []const u8) bool {
    for (fallback_devices) |fallback| {
        if (std.mem.eql(u8, name, fallback)) return true;
    }
    return false;
}

fn hasLink(sock: *nl.NetlinkSocket, name: []const u8) bool {
    _ = link.linkByName(sock, name) catch return false;
    return true;
}

fn addDummy(sock: *nl.NetlinkSocket, name: []const u8) !i32 {
    var attrs = types.LinkAttrs{};
    attrs.setName(name);
    attrs.link_type = .dummy;
    try link.linkAdd(sock, &attrs);
    return (try link.linkByName(sock, name)).index;
}

// Move a link into the namespace behind `ns_fd`.
fn moveLink(sock: *nl.NetlinkSocket, index: i32, ns_fd: netns.fd_t) !void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    const info = nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = index };
    req.addData(std.mem.asBytes(&info));
    var attr = nl.RtAttr.init(testing.allocator, nl.IFLA_NET_NS_FD, &nl.uint32Attr(@bitCast(ns_fd)));
    defer attr.deinit();
    req.addRtAttr(&attr);
    const msgs = try req.executeAlloc(sock, testing.allocator);
    for (msgs) |m| testing.allocator.free(m);
    testing.allocator.free(msgs);
}

test "integration: create a namespace without leaving the current one" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const original = try netns.openCurrent();
    defer netns.close(original);

    const created = try netns.create();
    defer netns.close(created);

    try testing.expect(try netns.isCurrent(original));
    try testing.expect(!try netns.same(original, created));
    try testing.expect(!try netns.isCurrent(created));

    const second = try netns.create();
    defer netns.close(second);
    try testing.expect(!try netns.same(created, second));
    try testing.expect(try netns.isCurrent(original));
}

test "integration: unshare, enter and switch back" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const original = try netns.openCurrent();
    defer netns.close(original);

    var created: netns.fd_t = -1;
    defer if (created != -1) netns.close(created);
    {
        var sw = try netns.Switch.begin();
        defer sw.restore() catch @panic("could not return to the original network namespace");
        created = try netns.unshare();
        try testing.expect(try netns.isCurrent(created));
        try testing.expect(!try netns.isCurrent(original));

        // A socket opened now lives in the new namespace, which has a
        // loopback device that is down.
        var inside = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
        defer inside.close();
        const lo = try link.linkByName(&inside, "lo");
        try testing.expect(!lo.isUp());
    }
    try testing.expect(try netns.isCurrent(original));

    {
        var sw = try netns.Switch.enter(created);
        defer sw.restore() catch @panic("could not return to the original network namespace");
        try testing.expect(try netns.isCurrent(created));
        // The thread's own handle and the per-task path name the same
        // namespace.
        var buf: [64]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "/proc/{d}/task/{d}/ns/net", .{ linux.getpid(), linux.gettid() });
        const by_path = try netns.openByPath(path);
        defer netns.close(by_path);
        try testing.expect(try netns.same(by_path, created));
        try sw.restore();
        try testing.expect(try netns.isCurrent(original));
        // A second restore is a no-op.
        try sw.restore();
    }
    try testing.expect(try netns.isCurrent(original));

    // enter moves the thread for good, until it is moved back.
    {
        defer netns.enter(original) catch @panic("could not return to the original network namespace");
        try netns.enter(created);
        try testing.expect(try netns.isCurrent(created));
    }
    try testing.expect(try netns.isCurrent(original));
}

test "integration: a socket opened in another namespace sees only that namespace" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const original = try netns.openCurrent();
    defer netns.close(original);
    const created = try netns.create();
    defer netns.close(created);

    var here = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer here.close();
    var there = try netns.openSocketAt(created, nl.NETLINK_ROUTE);
    defer there.close();
    try testing.expect(try netns.isCurrent(original));
    try testing.expect(there.sa.pid != 0);

    // The new namespace holds nothing but its loopback device.
    const links = try link.linkList(&there, testing.allocator);
    defer testing.allocator.free(links);
    var lo_seen = false;
    for (links) |l| {
        if (std.mem.eql(u8, l.getName(), "lo")) {
            lo_seen = true;
            try testing.expectEqual(@as(i32, 1), l.index);
            try testing.expect(!l.isUp());
        } else if (!isFallbackDevice(l.getName())) {
            std.debug.print("unexpected link in a new namespace: {s}\n", .{l.getName()});
            return error.UnexpectedLink;
        }
    }
    try testing.expect(lo_seen);
    // The loopback device of the original namespace is a different one.
    const lo_here = try link.linkByName(&here, "lo");
    if (lo_here.isUp()) try testing.expect(!(try link.linkByName(&there, "lo")).isUp());

    // A link created here is invisible there, until it is moved over.
    const name = "zt_ns_move";
    if (link.linkByName(&here, name)) |old| link.linkDel(&here, old.index) catch {} else |_| {}
    const index = try addDummy(&here, name);
    var moved = false;
    defer if (!moved) link.linkDel(&here, index) catch {};
    try testing.expect(hasLink(&here, name));
    try testing.expect(!hasLink(&there, name));

    try moveLink(&here, index, created);
    moved = true;
    try testing.expect(!hasLink(&here, name));
    try testing.expect(hasLink(&there, name));

    // The socket keeps working in its namespace after the thread has left.
    try link.linkDel(&there, (try link.linkByName(&there, name)).index);
    try testing.expect(!hasLink(&there, name));

    // Opening in the current namespace is the same as opening directly.
    var same_ns = try netns.openSocketAt(original, nl.NETLINK_ROUTE);
    defer same_ns.close();
    try testing.expectEqual((try link.linkByName(&here, "lo")).isUp(), (try link.linkByName(&same_ns, "lo")).isUp());
    try testing.expect(try netns.isCurrent(original));
}

test "integration: failures of openSocketAt leave the thread where it was" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const original = try netns.openCurrent();
    defer netns.close(original);
    const created = try netns.create();
    defer netns.close(created);

    try testing.expectError(error.NotANamespace, netns.openSocketAt(-1, nl.NETLINK_ROUTE));
    try testing.expect(try netns.isCurrent(original));

    // No such netlink family: the open fails inside the other namespace.
    try testing.expectError(error.SocketOpenFailed, netns.openSocketAt(created, 1));
    try testing.expect(try netns.isCurrent(original));

    // No descriptor is leaked by either path.
    const probe_before = try netns.openCurrent();
    netns.close(probe_before);
    for (0..8) |_| {
        _ = netns.openSocketAt(created, 1) catch {};
        var sock = try netns.openSocketAt(created, nl.NETLINK_ROUTE);
        sock.close();
    }
    const probe_after = try netns.openCurrent();
    netns.close(probe_after);
    try testing.expectEqual(probe_before, probe_after);
}

test "integration: assign and read back a namespace id by fd" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    // Ids are local to a namespace: work inside a fresh one so that nothing
    // is left behind in the namespace of the test runner.
    const scope = try netns.create();
    defer netns.close(scope);
    const target = try netns.create();
    defer netns.close(target);
    const other = try netns.create();
    defer netns.close(other);

    var sock = try netns.openSocketAt(scope, nl.NETLINK_ROUTE);
    defer sock.close();

    try testing.expectEqual(netns.NETNSA_NSID_NOT_ASSIGNED, try netns.getNetNsIdByFd(&sock, target));

    const want: i32 = @intCast((@as(u32, @intCast(linux.getpid())) << 16) & 0x7fffffff | 0x1234);
    try netns.setNetNsIdByFd(&sock, target, want);
    try testing.expectEqual(want, try netns.getNetNsIdByFd(&sock, target));

    // An id is fixed once set, and unique.
    try testing.expectError(error.NetlinkError, netns.setNetNsIdByFd(&sock, target, want + 1));
    try testing.expectEqual(@as(u32, @backingInt(linux.E.EXIST)), sock.last_errno);
    try testing.expectError(error.NetlinkError, netns.setNetNsIdByFd(&sock, other, want));
    try testing.expectEqual(want, try netns.getNetNsIdByFd(&sock, target));
    try testing.expectEqual(netns.NETNSA_NSID_NOT_ASSIGNED, try netns.getNetNsIdByFd(&sock, other));

    // A negative id lets the kernel choose one.
    try netns.setNetNsIdByFd(&sock, other, netns.NETNSA_NSID_NOT_ASSIGNED);
    const chosen = try netns.getNetNsIdByFd(&sock, other);
    try testing.expect(chosen >= 0 and chosen != want);

    // The ids exist only in `scope`.
    var outside = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
    defer outside.close();
    try testing.expect(want != try netns.getNetNsIdByFd(&outside, target));
}

test "integration: assign and read back a namespace id by pid" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const original = try netns.openCurrent();
    defer netns.close(original);
    const scope = try netns.create();
    defer netns.close(scope);
    const target = try netns.create();
    defer netns.close(target);

    var sock = try netns.openSocketAt(scope, nl.NETLINK_ROUTE);
    defer sock.close();

    const tid: u32 = @intCast(linux.gettid());
    const want: i32 = @intCast((tid << 16) & 0x7fffffff | 0x4321);
    {
        // A pid names the namespace its task runs in, so the thread has to
        // be in the target namespace while the request is made.
        var sw = try netns.Switch.enter(target);
        defer sw.restore() catch @panic("could not return to the original network namespace");
        try testing.expectEqual(netns.NETNSA_NSID_NOT_ASSIGNED, try netns.getNetNsIdByPid(&sock, tid));
        try netns.setNetNsIdByPid(&sock, tid, want);
        try testing.expectEqual(want, try netns.getNetNsIdByPid(&sock, tid));
    }
    try testing.expect(try netns.isCurrent(original));
    try testing.expectEqual(want, try netns.getNetNsIdByFd(&sock, target));
    // Back in the original namespace the same pid names another namespace.
    try testing.expect(want != try netns.getNetNsIdByPid(&sock, tid));

    // No such task.
    try testing.expectError(error.NetlinkError, netns.getNetNsIdByPid(&sock, 0x3fff_fff0));
}

test "integration: namespace id notifications" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const scope = try netns.create();
    defer netns.close(scope);
    const target = try netns.create();
    defer netns.close(target);

    var events = try netns.openSocketAt(scope, nl.NETLINK_ROUTE);
    defer events.close();
    try events.addMembership(netns.RTNLGRP_NSID);
    var sock = try netns.openSocketAt(scope, nl.NETLINK_ROUTE);
    defer sock.close();

    try netns.setNetNsIdByFd(&sock, target, 314);

    var buf: [4096]u8 = undefined;
    try testing.expect(try events.waitReadable(2000));
    var it = nl.messages(try events.receiveEvents(&buf));
    const msg = it.next().?;
    try testing.expectEqual(netns.RTM_NEWNSID, msg.type_);
    try testing.expectEqual(@as(?i32, 314), netns.parseNsIdMsg(msg.data));
}

test "integration: open a named namespace" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const created = try netns.create();
    defer netns.close(created);

    // Name it the way `ip netns add` does: a bind mount of the namespace
    // file onto a file in /run/netns.
    _ = linux.mkdir("/run", 0o755);
    _ = linux.mkdir(netns.named_dir, 0o755);
    const name = "zt_ns_named";
    const path = netns.named_dir ++ "/" ++ name;
    _ = linux.umount2(path, 2);
    _ = linux.unlink(path);
    const file_rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o444);
    if (linux.errno(file_rc) != .SUCCESS) return error.SkipZigTest;
    _ = linux.close(@intCast(file_rc));
    defer _ = linux.unlink(path);

    // Before the mount the file is an ordinary one.
    {
        const plain = try netns.openByName(name);
        defer netns.close(plain);
        try testing.expectError(error.NotANamespace, netns.openSocketAt(plain, nl.NETLINK_ROUTE));
    }

    var src_buf: [64]u8 = undefined;
    const src = try std.mem.printSentinel(&src_buf, "/proc/self/fd/{d}", .{created}, 0);
    if (linux.errno(linux.mount(src, path, null, linux.MS.BIND, 0)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.umount2(path, 2);

    const named = try netns.openByName(name);
    defer netns.close(named);
    try testing.expect(try netns.same(named, created));
    const by_path = try netns.openByPath(path);
    defer netns.close(by_path);
    try testing.expect(try netns.same(by_path, created));

    var sock = try netns.openSocketAt(named, nl.NETLINK_ROUTE);
    defer sock.close();
    try testing.expectEqual(@as(i32, 0), try netns.getNetNsIdByFd(&sock, named) + 1);
}

test "integration: notifications from all namespaces carry the namespace id" {
    if (linux.getuid() != 0) return error.SkipZigTest;
    const scope = try netns.create();
    defer netns.close(scope);
    const remote = try netns.create();
    defer netns.close(remote);

    var listener = try netns.openSocketAt(scope, nl.NETLINK_ROUTE);
    defer listener.close();
    try listener.addMembership(nl.RTNLGRP_LINK);
    try sockopt.setListenAllNsid(&listener, true);
    try testing.expectEqual(@as(u32, 1), try sockopt.getNetlinkOption(&listener, sockopt.NETLINK_LISTEN_ALL_NSID));
    try sockopt.setReceiveTimeout(&listener, 2 * std.time.us_per_s);

    var local = try netns.openSocketAt(scope, nl.NETLINK_ROUTE);
    defer local.close();
    var far = try netns.openSocketAt(remote, nl.NETLINK_ROUTE);
    defer far.close();

    var buf: [8192]u8 = undefined;

    // Without an id in the listener's namespace the remote one is not heard.
    _ = try addDummy(&far, "zt_ns_far0");
    _ = try addDummy(&local, "zt_ns_near");
    {
        const got = try sockopt.receiveEventsNsid(&listener, &buf);
        try testing.expect(got.nsid == null);
        var it = nl.messages(got.data);
        const msg = it.next().?;
        try testing.expectEqual(nl.RTM_NEWLINK, msg.type_);
        try testing.expectEqualStrings("zt_ns_near", link.parseLinkMsg(msg.data).getName());
    }

    try netns.setNetNsIdByFd(&local, remote, 77);
    _ = try addDummy(&far, "zt_ns_far1");
    while (true) {
        const got = try sockopt.receiveEventsNsid(&listener, &buf);
        var it = nl.messages(got.data);
        const msg = it.next().?;
        if (msg.type_ != nl.RTM_NEWLINK) continue;
        const name = link.parseLinkMsg(msg.data).getName();
        if (!std.mem.eql(u8, name, "zt_ns_far1")) {
            try testing.expectEqualStrings("zt_ns_near", name);
            try testing.expect(got.nsid == null);
            continue;
        }
        try testing.expectEqual(@as(?i32, 77), got.nsid);
        break;
    }

    // A buffer too small for the datagram.
    _ = try addDummy(&far, "zt_ns_far2");
    var small: [16]u8 = undefined;
    try testing.expectError(error.MessageTruncated, sockopt.receiveEventsNsid(&listener, &small));
}

test "integration: unshare without room for the new handle leaves the thread where it was" {
    if (!isRoot()) return error.SkipZigTest;
    const original = try netns.openCurrent();
    defer netns.close(original);

    // Allow exactly one more file descriptor than are open now.
    const next_fd = try netns.openCurrent();
    netns.close(next_fd);
    var limit: linux.rlimit = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &limit)));
    var tight = limit;
    tight.cur = @intCast(next_fd + 1);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &tight)));
    const result = netns.unshare();
    const restored = linux.errno(linux.setrlimit(.NOFILE, &limit));
    defer netns.enter(original) catch @panic("could not return to the original network namespace");
    try testing.expectEqual(linux.E.SUCCESS, restored);

    if (result) |fd| netns.close(fd) else |_| {}
    try testing.expectError(error.TooManyOpenFiles, result);
    try testing.expect(try netns.isCurrent(original));
    // Nothing leaked either.
    const again = try netns.openCurrent();
    defer netns.close(again);
    try testing.expectEqual(next_fd, again);
}
