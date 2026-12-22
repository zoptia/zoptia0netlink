const std = @import("std");
const linux = std.os.linux;
const nl = @import("nl.zig");

// Network namespaces: handles (file descriptors), switching the calling
// thread between namespaces, opening netlink sockets inside another
// namespace, and the kernel's namespace ids.
//
// A namespace handle is a file descriptor of an nsfs file such as
// /proc/<pid>/ns/net or /run/netns/<name>. The caller owns every handle
// returned here and closes it with `close`.
//
//     const ns = try netns.openByName("blue");
//     defer netns.close(ns);
//     var sock = try netns.openSocketAt(ns, nl.NETLINK_ROUTE);
//     defer sock.close();
//     const links = try link.linkList(&sock, allocator); // links of "blue"
//
// The namespace a thread runs in is a property of that thread, not of the
// process: `enter`, `unshare` and `Switch` only affect the calling thread.
// A socket keeps the namespace it was opened in for its whole life, so a
// socket from `openSocketAt` can be used from any thread afterwards.

pub const fd_t = linux.fd_t;

// --- Namespace ids ----------------------------------------------------------
//
// A namespace id (nsid) is a small number by which one namespace refers to
// another, for example in IFLA_LINK_NETNSID of a veth whose peer lives
// elsewhere. Ids are local to the namespace of the socket that asks. An id
// is assigned explicitly with `setNetNsIdByPid` / `setNetNsIdByFd`, or by the
// kernel when it first needs one, and cannot be changed afterwards.

pub const RTM_NEWNSID: u16 = 88;
pub const RTM_DELNSID: u16 = 89;
pub const RTM_GETNSID: u16 = 90;

// Multicast group carrying RTM_NEWNSID and RTM_DELNSID notifications; their
// payload is decoded by `parseNsIdMsg`.
pub const RTNLGRP_NSID: u32 = 28;

pub const NETNSA_NONE: u16 = 0;
pub const NETNSA_NSID: u16 = 1;
pub const NETNSA_PID: u16 = 2;
pub const NETNSA_FD: u16 = 3;
pub const NETNSA_TARGET_NSID: u16 = 4;
pub const NETNSA_CURRENT_NSID: u16 = 5;

// The id reported for a namespace that has none. Passed to the set
// functions, it asks the kernel to pick a free id.
pub const NETNSA_NSID_NOT_ASSIGNED: i32 = -1;

// struct rtgenmsg: fixed header of RTM_*NSID messages. On the wire it is
// padded to four bytes before the attributes.
pub const RtGenMsg = extern struct {
    family: u8 = 0,
};

pub const NetNsIdError = error{
    NetlinkError,
    SocketOpenFailed,
    BindFailed,
    SendFailed,
    RecvFailed,
    ShortRead,
    WrongSenderPid,
    InvalidMessage,
    GetSockNameFailed,
    OutOfMemory,
    SocketError,
    DumpInterrupted,
    RequestTooLarge,
    Unexpected,
    // The kernel's reply carried no namespace id.
    EmptyReply,
};

// How a request names the namespace it is about.
pub const NsTarget = union(enum) {
    // A process (really: thread) id; the namespace that task runs in.
    pid: u32,
    // A namespace handle.
    fd: fd_t,
};

// getNetNsIdByPid looks up the id of the namespace the given task runs in.
// Returns NETNSA_NSID_NOT_ASSIGNED (-1) if the namespace has no id.
pub fn getNetNsIdByPid(sock: *nl.NetlinkSocket, pid: u32) NetNsIdError!i32 {
    return getNetNsId(sock, .{ .pid = pid });
}

// getNetNsIdByFd looks up the id of the namespace behind a namespace handle.
// Returns NETNSA_NSID_NOT_ASSIGNED (-1) if the namespace has no id.
pub fn getNetNsIdByFd(sock: *nl.NetlinkSocket, fd: fd_t) NetNsIdError!i32 {
    return getNetNsId(sock, .{ .fd = fd });
}

// setNetNsIdByPid assigns an id to the namespace the given task runs in. A
// negative `nsid` lets the kernel choose. Fails (EEXIST) if the namespace
// already has an id or the id is taken.
// Equivalent to: `ip netns set $pid $nsid`
pub fn setNetNsIdByPid(sock: *nl.NetlinkSocket, pid: u32, nsid: i32) NetNsIdError!void {
    return setNetNsId(sock, .{ .pid = pid }, nsid);
}

// setNetNsIdByFd assigns an id to the namespace behind a namespace handle. A
// negative `nsid` lets the kernel choose. Fails (EEXIST) if the namespace
// already has an id or the id is taken.
// Equivalent to: `ip netns set $name $nsid`
pub fn setNetNsIdByFd(sock: *nl.NetlinkSocket, fd: fd_t, nsid: i32) NetNsIdError!void {
    return setNetNsId(sock, .{ .fd = fd }, nsid);
}

pub fn getNetNsId(sock: *nl.NetlinkSocket, target: NsTarget) NetNsIdError!i32 {
    var req = nl.NetlinkRequest.init(RTM_GETNSID, 0);
    buildGetNsIdRequest(&req, target);

    const allocator = std.heap.page_allocator;
    const msgs = req.executeAlloc(sock, allocator) catch |err| return mapExecuteError(err);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }
    for (msgs) |data| {
        if (parseNsIdMsg(data)) |nsid| return nsid;
    }
    return error.EmptyReply;
}

pub fn setNetNsId(sock: *nl.NetlinkSocket, target: NsTarget, nsid: i32) NetNsIdError!void {
    var req = nl.NetlinkRequest.init(RTM_NEWNSID, nl.NLM_F_ACK);
    buildSetNsIdRequest(&req, target, nsid);

    const allocator = std.heap.page_allocator;
    const msgs = req.executeAlloc(sock, allocator) catch |err| return mapExecuteError(err);
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

fn mapExecuteError(err: anyerror) NetNsIdError {
    return switch (err) {
        error.NetlinkError => error.NetlinkError,
        error.SendFailed => error.SendFailed,
        error.RecvFailed => error.RecvFailed,
        error.ShortRead => error.ShortRead,
        error.WrongSenderPid => error.WrongSenderPid,
        error.InvalidMessage => error.InvalidMessage,
        error.OutOfMemory => error.OutOfMemory,
        error.DumpInterrupted => error.DumpInterrupted,
        error.RequestTooLarge => error.RequestTooLarge,
        else => error.Unexpected,
    };
}

fn addAttr(req: *nl.NetlinkRequest, attr_type: u16, data: []const u8) void {
    var attr = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer attr.deinit();
    req.addRtAttr(&attr);
}

fn addHeaderAndTarget(req: *nl.NetlinkRequest, target: NsTarget) void {
    var header: [nl.NLMSG_ALIGNTO]u8 = @splat(0);
    const msg = RtGenMsg{ .family = nl.FAMILY_ALL };
    header[0..@sizeOf(RtGenMsg)].* = std.mem.asBytes(&msg).*;
    req.addData(&header);

    switch (target) {
        .pid => |pid| addAttr(req, NETNSA_PID, &nl.uint32Attr(pid)),
        .fd => |fd| addAttr(req, NETNSA_FD, &nl.uint32Attr(@bitCast(fd))),
    }
}

// Fill `req` with the rtgenmsg and attribute of an RTM_GETNSID request.
pub fn buildGetNsIdRequest(req: *nl.NetlinkRequest, target: NsTarget) void {
    addHeaderAndTarget(req, target);
}

// Fill `req` with the rtgenmsg and attributes of an RTM_NEWNSID request.
pub fn buildSetNsIdRequest(req: *nl.NetlinkRequest, target: NsTarget, nsid: i32) void {
    addHeaderAndTarget(req, target);
    addAttr(req, NETNSA_NSID, &nl.uint32Attr(@bitCast(nsid)));
}

// Decode an RTM_NEWNSID or RTM_DELNSID payload (rtgenmsg followed by
// attributes) and return its namespace id, NETNSA_NSID_NOT_ASSIGNED (-1) for
// a namespace without one. Returns null for a message too short to hold the
// header or without a NETNSA_NSID attribute.
pub fn parseNsIdMsg(data: []const u8) ?i32 {
    const header_len = nl.nlmsgAlign(@sizeOf(RtGenMsg));
    if (data.len < header_len) return null;

    var iter = nl.parseAttrs(data[header_len..]);
    while (iter.next()) |attr| {
        if (attr.type_ == NETNSA_NSID and attr.data.len >= 4) return nl.readInt32(attr.data);
    }
    return null;
}

// --- Namespace handles ------------------------------------------------------

pub const NamespaceError = error{
    // The path does not fit the path buffer or contains a NUL byte.
    InvalidPath,
    // No such namespace file, or no such process.
    NotFound,
    // Missing privilege: entering or creating a network namespace needs
    // CAP_SYS_ADMIN.
    PermissionDenied,
    // The file descriptor is not a network namespace handle.
    NotANamespace,
    // The process or system file descriptor limit is reached.
    TooManyOpenFiles,
    OpenFailed,
    UnshareFailed,
    SetNsFailed,
    StatFailed,
    // The calling thread could not be returned to the namespace it started
    // in and is still running in the other one. Nothing this thread does
    // with the network afterwards can be trusted; a caller that cannot
    // terminate the thread should treat the error as fatal.
    NamespaceRestoreFailed,
};

// Directory in which iproute2 keeps named namespaces (`ip netns add`).
pub const named_dir = "/run/netns";

// openCurrent returns a handle to the namespace of the calling thread.
pub fn openCurrent() NamespaceError!fd_t {
    return openZ("/proc/thread-self/ns/net");
}

// openByPid returns a handle to the namespace the given process runs in.
pub fn openByPid(pid: linux.pid_t) NamespaceError!fd_t {
    var buf: [40]u8 = undefined;
    const path = std.mem.printSentinel(&buf, "/proc/{d}/ns/net", .{pid}, 0) catch return error.InvalidPath;
    return openZ(path);
}

// openByName returns a handle to a named namespace: /run/netns/<name>.
pub fn openByName(name: []const u8) NamespaceError!fd_t {
    if (name.len == 0 or std.mem.findAny(u8, name, "/\x00") != null) return error.InvalidPath;
    var buf: [linux.PATH_MAX]u8 = undefined;
    const path = std.mem.printSentinel(&buf, named_dir ++ "/{s}", .{name}, 0) catch return error.InvalidPath;
    return openZ(path);
}

// openByPath returns a handle to the namespace behind any nsfs path, such as
// /proc/<pid>/task/<tid>/ns/net or a bind mount of one. That the file really
// is a network namespace is only checked when the handle is used.
pub fn openByPath(path: []const u8) NamespaceError!fd_t {
    var buf: [linux.PATH_MAX]u8 = undefined;
    if (path.len == 0 or path.len >= buf.len) return error.InvalidPath;
    if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidPath;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return openZ(buf[0..path.len :0]);
}

fn openZ(path: [*:0]const u8) NamespaceError!fd_t {
    while (true) {
        const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            .NOENT, .NOTDIR, .SRCH => return error.NotFound,
            .ACCES, .PERM => return error.PermissionDenied,
            .MFILE, .NFILE => return error.TooManyOpenFiles,
            .NAMETOOLONG => return error.InvalidPath,
            else => return error.OpenFailed,
        }
    }
}

// close releases a namespace handle. The namespace itself lives on while a
// process, a socket, a bind mount or another handle refers to it.
pub fn close(ns_fd: fd_t) void {
    _ = linux.close(ns_fd);
}

// enter moves the calling thread into the namespace behind `ns_fd`.
// Equivalent to setns(ns_fd, CLONE_NEWNET).
pub fn enter(ns_fd: fd_t) NamespaceError!void {
    const rc = linux.setns(ns_fd, linux.CLONE.NEWNET);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .PERM => return error.PermissionDenied,
        .INVAL, .BADF => return error.NotANamespace,
        else => return error.SetNsFailed,
    }
}

// unshare moves the calling thread into a new, empty network namespace (it
// holds only a loopback device, which is down) and returns a handle to it.
// The thread stays in the new namespace; use `create` to get a new namespace
// without leaving the current one. On failure the thread is still in the
// namespace it started in, except for error.NamespaceRestoreFailed.
pub fn unshare() NamespaceError!fd_t {
    var sw = try Switch.begin();
    unshareNet() catch |err| {
        // The thread has not moved.
        close(sw.original);
        return err;
    };
    const new_fd = openCurrent() catch |err| {
        try sw.restore();
        return err;
    };
    close(sw.original);
    return new_fd;
}

fn unshareNet() NamespaceError!void {
    const rc = linux.unshare(linux.CLONE.NEWNET);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .PERM => return error.PermissionDenied,
        else => return error.UnshareFailed,
    }
}

// create makes a new, empty network namespace and returns a handle to it,
// with the calling thread back in the namespace it started in. The new
// namespace disappears when its last handle, socket and process are gone.
pub fn create() NamespaceError!fd_t {
    var sw = try Switch.begin();
    unshareNet() catch |err| {
        // The thread has not moved.
        close(sw.original);
        return err;
    };
    const new_fd = openCurrent() catch |err| {
        // Being in the wrong namespace outweighs the failed open.
        try sw.restore();
        return err;
    };
    sw.restore() catch |err| {
        close(new_fd);
        return err;
    };
    return new_fd;
}

// What identifies a namespace: two handles refer to the same namespace
// exactly when their identities are equal.
pub const Identity = struct {
    dev_major: u32,
    dev_minor: u32,
    ino: u64,

    pub fn eql(a: Identity, b: Identity) bool {
        return a.dev_major == b.dev_major and a.dev_minor == b.dev_minor and a.ino == b.ino;
    }
};

pub fn identity(ns_fd: fd_t) NamespaceError!Identity {
    var stx: linux.Statx = undefined;
    const rc = linux.statx(ns_fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &stx);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .BADF => return error.NotANamespace,
        else => return error.StatFailed,
    }
    return .{ .dev_major = stx.dev_major, .dev_minor = stx.dev_minor, .ino = stx.ino };
}

// Whether two handles refer to the same namespace.
pub fn same(a: fd_t, b: fd_t) NamespaceError!bool {
    return (try identity(a)).eql(try identity(b));
}

// Whether the calling thread currently runs in the namespace behind `ns_fd`.
pub fn isCurrent(ns_fd: fd_t) NamespaceError!bool {
    const current = try openCurrent();
    defer close(current);
    return same(current, ns_fd);
}

// A temporary stay of the calling thread in another namespace.
//
//     var sw = try netns.Switch.enter(ns);
//     defer sw.restore() catch @panic("thread is stuck in a foreign namespace");
//     ... runs inside `ns` ...
//
// `restore` must run on the thread that called `enter`.
pub const Switch = struct {
    // Handle to the namespace to return to; -1 once restored.
    original: fd_t,

    // Remember the current namespace without leaving it.
    pub fn begin() NamespaceError!Switch {
        return .{ .original = try openCurrent() };
    }

    // Remember the current namespace and move the thread into `ns_fd`.
    pub fn enter(ns_fd: fd_t) NamespaceError!Switch {
        const sw = try begin();
        netns_enter(ns_fd) catch |err| {
            close(sw.original);
            return err;
        };
        return sw;
    }

    // Move the thread back and release the remembered handle. Calling it
    // again is a no-op. On failure the thread is still in the other
    // namespace and the handle is kept, so `restore` may be retried.
    pub fn restore(self: *Switch) error{NamespaceRestoreFailed}!void {
        if (self.original == -1) return;
        netns_enter(self.original) catch return error.NamespaceRestoreFailed;
        close(self.original);
        self.original = -1;
    }
};

const netns_enter = enter;

pub const OpenSocketAtError = NamespaceError || error{
    SocketOpenFailed,
    BindFailed,
    GetSockNameFailed,
};

// openSocketAt opens a netlink socket inside the namespace behind `ns_fd`
// and returns with the calling thread back in the namespace it started in.
// Every request sent on the socket acts on that namespace; multicast groups
// can be joined afterwards with `addMembership`.
//
// error.NamespaceRestoreFailed means the thread could not be moved back and
// is still in the target namespace; no socket is returned in that case.
pub fn openSocketAt(ns_fd: fd_t, protocol: u32) OpenSocketAtError!nl.NetlinkSocket {
    var sw = try Switch.enter(ns_fd);
    var sock = nl.NetlinkSocket.open(protocol) catch |err| {
        // Being in the wrong namespace outweighs the failed open.
        try sw.restore();
        return switch (err) {
            error.BindFailed => error.BindFailed,
            error.GetSockNameFailed => error.GetSockNameFailed,
            else => error.SocketOpenFailed,
        };
    };
    sw.restore() catch |err| {
        sock.close();
        return err;
    };
    return sock;
}
