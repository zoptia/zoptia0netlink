const std = @import("std");
const linux = std.os.linux;
const nl = @import("nl.zig");

// Options of a netlink socket: timeouts, receive buffer size, and the
// SOL_NETLINK switches (extended acks, strict checking, capped acks,
// notifications from all namespaces).
//
//     var sock = try nl.NetlinkSocket.open(nl.NETLINK_ROUTE);
//     try sockopt.setSocketTimeout(&sock, 2 * std.time.us_per_s);
//     try sockopt.setReceiveBufferSize(&sock, 1 << 20, false);

pub const SockOptError = error{
    // The option needs a capability the caller lacks: CAP_NET_ADMIN for
    // the FORCE buffer sizes, CAP_NET_BROADCAST for NETLINK_LISTEN_ALL_NSID.
    PermissionDenied,
    // The kernel does not know the option.
    UnsupportedOption,
    // The kernel rejected the value.
    InvalidValue,
    // The file descriptor is closed or not a socket.
    BadSocket,
    Unexpected,
};

// SOL_NETLINK options beyond those `nl.zig` names.
pub const NETLINK_PKTINFO: u32 = 3;
pub const NETLINK_BROADCAST_ERROR: u32 = 4;
pub const NETLINK_NO_ENOBUFS: u32 = 5;
pub const NETLINK_LISTEN_ALL_NSID: u32 = 8;
pub const NETLINK_LIST_MEMBERSHIPS: u32 = 9;
pub const NETLINK_CAP_ACK: u32 = 10;

fn mapErrno(rc: usize) SockOptError!void {
    return switch (linux.errno(rc)) {
        .SUCCESS => {},
        .PERM, .ACCES => error.PermissionDenied,
        .NOPROTOOPT, .OPNOTSUPP => error.UnsupportedOption,
        .INVAL, .DOM => error.InvalidValue,
        .BADF, .NOTSOCK => error.BadSocket,
        else => error.Unexpected,
    };
}

fn setOption(fd: linux.fd_t, level: i32, option: u32, value: []const u8) SockOptError!void {
    return mapErrno(linux.setsockopt(fd, level, option, value.ptr, @intCast(value.len)));
}

fn getOption(fd: linux.fd_t, level: i32, option: u32, value: []u8) SockOptError!void {
    var len: linux.socklen_t = @intCast(value.len);
    try mapErrno(linux.getsockopt(fd, level, option, value.ptr, &len));
    if (len != value.len) return error.Unexpected;
}

fn setInt(fd: linux.fd_t, level: i32, option: u32, value: i32) SockOptError!void {
    return setOption(fd, level, option, std.mem.asBytes(&value));
}

fn getInt(fd: linux.fd_t, level: i32, option: u32) SockOptError!i32 {
    var value: i32 = 0;
    try getOption(fd, level, option, std.mem.asBytes(&value));
    return value;
}

// --- SOL_NETLINK ------------------------------------------------------------

// Set a SOL_NETLINK option (`nl.NETLINK_EXT_ACK`, `NETLINK_NO_ENOBUFS`, ...)
// to an integer value; the switches take 0 or 1.
pub fn setNetlinkOption(sock: *nl.NetlinkSocket, option: u32, value: u32) SockOptError!void {
    return setInt(sock.fd, nl.SOL_NETLINK, option, @bitCast(value));
}

// Read back a SOL_NETLINK switch: 0 or 1.
pub fn getNetlinkOption(sock: *nl.NetlinkSocket, option: u32) SockOptError!u32 {
    return @bitCast(try getInt(sock.fd, nl.SOL_NETLINK, option));
}

// Extended acks: when on, a rejected request comes with the kernel's
// human-readable reason (see `NetlinkSocket.lastExtAck`). `NetlinkSocket`
// turns this on when it opens a socket.
pub fn setExtAck(sock: *nl.NetlinkSocket, enable: bool) SockOptError!void {
    return setNetlinkOption(sock, nl.NETLINK_EXT_ACK, @intFromBool(enable));
}

// Strict checking: when on, the kernel validates dump request headers and
// applies the filters they carry instead of ignoring them. `NetlinkSocket`
// turns this on when it opens a socket; the socket's `strict_check` field
// follows the setting.
pub fn setStrictCheck(sock: *nl.NetlinkSocket, enable: bool) SockOptError!void {
    try setNetlinkOption(sock, nl.NETLINK_GET_STRICT_CHK, @intFromBool(enable));
    sock.strict_check = enable;
}

// Capped acks: when on, an error reply no longer echoes the payload of the
// failed request, only its header.
pub fn setCapAck(sock: *nl.NetlinkSocket, enable: bool) SockOptError!void {
    return setNetlinkOption(sock, NETLINK_CAP_ACK, @intFromBool(enable));
}

// When on, a full receive buffer no longer makes the socket report lost
// notifications (error.Overrun); they are dropped silently.
pub fn setNoEnobufs(sock: *nl.NetlinkSocket, enable: bool) SockOptError!void {
    return setNetlinkOption(sock, NETLINK_NO_ENOBUFS, @intFromBool(enable));
}

// When on, the socket receives the notifications of every namespace that
// has an id in the socket's own namespace (see `netns.setNetNsIdByFd`), not
// only those of its own. `receiveEventsNsid` tells them apart. Needs
// CAP_NET_BROADCAST.
pub fn setListenAllNsid(sock: *nl.NetlinkSocket, enable: bool) SockOptError!void {
    return setNetlinkOption(sock, NETLINK_LISTEN_ALL_NSID, @intFromBool(enable));
}

pub const NsidDatagram = struct {
    // The part of the caller's buffer that holds the datagram; walk it
    // with `nl.messages`.
    data: []u8,
    // Id of the namespace the notifications come from, or null for the
    // socket's own namespace.
    nsid: ?i32,
};

pub const ReceiveError = error{
    // The kernel dropped notifications because the socket buffer was full.
    Overrun,
    // The buffer was too small for the datagram.
    MessageTruncated,
    // A receive timeout is set on the socket and expired.
    WouldBlock,
    RecvFailed,
};

// Like `NetlinkSocket.receiveEvents`, and also reports which namespace the
// datagram comes from. Other namespaces are only heard after
// `setListenAllNsid`.
pub fn receiveEventsNsid(sock: *nl.NetlinkSocket, buf: []u8) ReceiveError!NsidDatagram {
    while (true) {
        var from: linux.sockaddr.nl = undefined;
        var iov = [1]Iovec{.{ .base = buf.ptr, .len = buf.len }};
        var control: [64]u8 align(@alignOf(linux.cmsghdr)) = undefined;
        var msg = linux.msghdr{
            .name = @ptrCast(&from),
            .namelen = @sizeOf(linux.sockaddr.nl),
            .iov = &iov,
            .iovlen = 1,
            .control = &control,
            .controllen = control.len,
            .flags = 0,
        };
        // With MSG_TRUNC the kernel reports the real datagram length.
        const rc = linux.recvmsg(sock.fd, &msg, linux.MSG.TRUNC);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            .NOBUFS => return error.Overrun,
            .AGAIN => return error.WouldBlock,
            else => return error.RecvFailed,
        }
        const n: usize = @intCast(rc);
        if (n > buf.len) return error.MessageTruncated;
        if (msg.namelen < @sizeOf(linux.sockaddr.nl) or from.pid != nl.PID_KERNEL) continue;
        return .{ .data = buf[0..n], .nsid = parseNsidControl(control[0..@min(msg.controllen, control.len)]) };
    }
}

// Find the namespace id in the control messages of a received datagram.
// Returns null when there is none.
pub fn parseNsidControl(control: []const u8) ?i32 {
    const header_len = cmsgAlign(@sizeOf(linux.cmsghdr));
    var rest = control;
    while (rest.len >= @sizeOf(linux.cmsghdr)) {
        const hdr = nl.bytesAsValue(linux.cmsghdr, rest);
        if (hdr.len < @sizeOf(linux.cmsghdr) or hdr.len > rest.len) return null;
        if (hdr.level == linux.SOL.NETLINK and hdr.type == NETLINK_LISTEN_ALL_NSID and
            hdr.len >= header_len + @sizeOf(i32))
        {
            return nl.readInt32(rest[header_len..]);
        }
        const step = cmsgAlign(hdr.len);
        if (step >= rest.len) return null;
        rest = rest[step..];
    }
    return null;
}

// The I/O vector type of `linux.msghdr`.
const Iovec = @typeInfo(@FieldType(linux.msghdr, "iov")).pointer.child;

fn cmsgAlign(len: usize) usize {
    return std.mem.alignForward(usize, len, @alignOf(linux.cmsghdr));
}

// --- SOL_SOCKET -------------------------------------------------------------

pub const Timeouts = struct {
    // Microseconds; 0 means no timeout.
    send_us: u64,
    receive_us: u64,
};

// struct timeval as SO_SNDTIMEO and SO_RCVTIMEO use it: two C longs.
const Timeval = extern struct {
    sec: isize,
    usec: isize,
};

fn timevalOf(timeout_us: u64) SockOptError!Timeval {
    return .{
        .sec = std.math.cast(isize, timeout_us / std.time.us_per_s) orelse return error.InvalidValue,
        .usec = @intCast(timeout_us % std.time.us_per_s),
    };
}

fn setTimeout(sock: *nl.NetlinkSocket, option: u32, timeout_us: u64) SockOptError!void {
    const tv = try timevalOf(timeout_us);
    return setOption(sock.fd, linux.SOL.SOCKET, option, std.mem.asBytes(&tv));
}

fn getTimeout(sock: *nl.NetlinkSocket, option: u32) SockOptError!u64 {
    var tv: Timeval = undefined;
    try getOption(sock.fd, linux.SOL.SOCKET, option, std.mem.asBytes(&tv));
    if (tv.sec < 0 or tv.usec < 0) return error.Unexpected;
    return @as(u64, @intCast(tv.sec)) * std.time.us_per_s + @as(u64, @intCast(tv.usec));
}

// Bound how long a send may block, in microseconds; 0 removes the bound.
pub fn setSendTimeout(sock: *nl.NetlinkSocket, timeout_us: u64) SockOptError!void {
    return setTimeout(sock, linux.SO.SNDTIMEO, timeout_us);
}

// Bound how long a receive may wait for the kernel, in microseconds; 0
// removes the bound. A request whose reply does not arrive in time fails
// with error.RecvFailed, and `receiveEvents` with error.WouldBlock.
pub fn setReceiveTimeout(sock: *nl.NetlinkSocket, timeout_us: u64) SockOptError!void {
    return setTimeout(sock, linux.SO.RCVTIMEO, timeout_us);
}

// Set the send and the receive timeout. The kernel rounds the value up to
// its timer tick, which may be as coarse as ten milliseconds.
pub fn setSocketTimeout(sock: *nl.NetlinkSocket, timeout_us: u64) SockOptError!void {
    try setSendTimeout(sock, timeout_us);
    try setReceiveTimeout(sock, timeout_us);
}

pub fn getSocketTimeouts(sock: *nl.NetlinkSocket) SockOptError!Timeouts {
    return .{
        .send_us = try getTimeout(sock, linux.SO.SNDTIMEO),
        .receive_us = try getTimeout(sock, linux.SO.RCVTIMEO),
    };
}

// Ask for a receive buffer of `size` bytes. The kernel doubles the value to
// account for its bookkeeping and, unless `force` is set, caps the request
// at /proc/sys/net/core/rmem_max. `force` needs CAP_NET_ADMIN. A larger
// buffer makes a notification socket less likely to overrun.
pub fn setReceiveBufferSize(sock: *nl.NetlinkSocket, size: u32, force: bool) SockOptError!void {
    const value = std.math.cast(i32, size) orelse return error.InvalidValue;
    const option: u32 = if (force) linux.SO.RCVBUFFORCE else linux.SO.RCVBUF;
    return setInt(sock.fd, linux.SOL.SOCKET, option, value);
}

// The receive buffer size the kernel uses: twice what was asked for.
pub fn getReceiveBufferSize(sock: *nl.NetlinkSocket) SockOptError!u32 {
    return @intCast(try getInt(sock.fd, linux.SOL.SOCKET, linux.SO.RCVBUF));
}

// The netlink family (`nl.NETLINK_ROUTE`, ...) the socket was opened for.
pub fn socketProtocol(sock: *nl.NetlinkSocket) SockOptError!u32 {
    return @intCast(try getInt(sock.fd, linux.SOL.SOCKET, linux.SO.PROTOCOL));
}

// Whether the socket speaks the given netlink family.
pub fn socketSupportsFamily(sock: *nl.NetlinkSocket, protocol: u32) bool {
    return (socketProtocol(sock) catch return false) == protocol;
}

// Whether a socket of the given netlink family can be opened in the calling
// thread's namespace: false when the kernel lacks the family or its module
// is not loaded.
pub fn supportsNetlinkFamily(protocol: u32) bool {
    const rc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, protocol);
    if (linux.errno(rc) != .SUCCESS) return false;
    _ = linux.close(@intCast(rc));
    return true;
}
