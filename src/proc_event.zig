const std = @import("std");
const linux = std.os.linux;
const nl = @import("nl.zig");

// Process events from the kernel's process connector: every fork, exec and
// exit on the machine, credential and session changes, ptrace attachment,
// renames and core dumps.
//
//     var sub = try proc_event.Subscription.open(.{});
//     defer sub.close();
//     while (true) {
//         const event = sub.next() catch |err| switch (err) {
//             error.Overrun => continue, // events were lost
//             else => return err,
//         };
//         switch (event.data) {
//             .exec => |e| log("exec in {d}", .{e.process_tgid}),
//             .exit => |e| log("{d} exited with {d}", .{ e.process_tgid, e.exit_code }),
//             else => {},
//         }
//     }
//
// The connector exists only in the initial network namespace, and before
// Linux 6.6 listening needs CAP_NET_ADMIN. All ids are as seen from the
// initial pid namespace.

pub const NETLINK_CONNECTOR: u32 = 11;

// Connector id of the process event channel; CN_IDX_PROC is also the
// multicast group its events are sent to.
pub const CN_IDX_PROC: u32 = 0x1;
pub const CN_VAL_PROC: u32 = 0x1;

// enum proc_cn_mcast_op
pub const PROC_CN_MCAST_LISTEN: u32 = 1;
pub const PROC_CN_MCAST_IGNORE: u32 = 2;

// enum proc_cn_event: the `what` of an event. The values are single bits so
// that they can be combined into the event mask of `Options.events`.
pub const PROC_EVENT_NONE: u32 = 0x00000000;
pub const PROC_EVENT_FORK: u32 = 0x00000001;
pub const PROC_EVENT_EXEC: u32 = 0x00000002;
pub const PROC_EVENT_UID: u32 = 0x00000004;
pub const PROC_EVENT_GID: u32 = 0x00000040;
pub const PROC_EVENT_SID: u32 = 0x00000080;
pub const PROC_EVENT_PTRACE: u32 = 0x00000100;
pub const PROC_EVENT_COMM: u32 = 0x00000200;
// Mask bit only: exit events of processes that exited with a non-zero
// status. Such an event still arrives as PROC_EVENT_EXIT.
pub const PROC_EVENT_NONZERO_EXIT: u32 = 0x20000000;
pub const PROC_EVENT_COREDUMP: u32 = 0x40000000;
pub const PROC_EVENT_EXIT: u32 = 0x80000000;
pub const PROC_EVENT_ALL: u32 = PROC_EVENT_FORK | PROC_EVENT_EXEC | PROC_EVENT_UID |
    PROC_EVENT_GID | PROC_EVENT_SID | PROC_EVENT_PTRACE | PROC_EVENT_COMM |
    PROC_EVENT_NONZERO_EXIT | PROC_EVENT_COREDUMP | PROC_EVENT_EXIT;

// struct cb_id
pub const CbId = extern struct {
    idx: u32 = 0,
    val: u32 = 0,
};

// struct cn_msg: header of every connector message, followed by `len` bytes
// of data.
pub const CnMsg = extern struct {
    id: CbId = .{},
    seq: u32 = 0,
    ack: u32 = 0,
    len: u16 = 0,
    flags: u16 = 0,
};

// struct proc_input: data of a control message. Kernels before Linux 6.6
// only know the first field.
pub const ProcInput = extern struct {
    mcast_op: u32,
    event_type: u32 = 0,
};

// The fixed start of struct proc_event; the event specific part follows.
pub const ProcEventHeader = extern struct {
    what: u32 = 0,
    cpu: u32 = 0,
    // Nanoseconds since boot.
    timestamp_ns: u64 = 0,
};

const pid_t = linux.pid_t;

// In all events `*_pid` is a thread id and `*_tgid` the id of its process
// (thread group).

// struct fork_proc_event. The parent is the task that called fork or clone;
// a new thread has a `child_tgid` equal to `parent_tgid`.
pub const Fork = extern struct {
    parent_pid: pid_t = 0,
    parent_tgid: pid_t = 0,
    child_pid: pid_t = 0,
    child_tgid: pid_t = 0,
};

// struct exec_proc_event
pub const Exec = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
};

// struct id_proc_event for PROC_EVENT_UID: the new real and effective uid.
pub const Uid = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
    ruid: u32 = 0,
    euid: u32 = 0,
};

// struct id_proc_event for PROC_EVENT_GID: the new real and effective gid.
pub const Gid = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
    rgid: u32 = 0,
    egid: u32 = 0,
};

// struct sid_proc_event: the process started a new session.
pub const Sid = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
};

// struct ptrace_proc_event. A tracer of 0 means the tracer detached.
pub const Ptrace = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
    tracer_pid: pid_t = 0,
    tracer_tgid: pid_t = 0,
};

// struct comm_proc_event: the task changed its name.
pub const Comm = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
    comm: [16]u8 = @splat(0),

    // The new name, without the NUL padding.
    pub fn name(self: *const Comm) []const u8 {
        return std.mem.sliceTo(&self.comm, 0);
    }
};

// struct coredump_proc_event
pub const Coredump = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
    parent_pid: pid_t = 0,
    parent_tgid: pid_t = 0,
};

// struct exit_proc_event
pub const Exit = extern struct {
    process_pid: pid_t = 0,
    process_tgid: pid_t = 0,
    // The wait status: the exit status is in bits 8 to 15, the terminating
    // signal in the low seven bits.
    exit_code: u32 = 0,
    // The signal sent to the parent, normally SIGCHLD; -1 (as u32) for a
    // thread that is not the last of its process.
    exit_signal: u32 = 0,
    parent_pid: pid_t = 0,
    parent_tgid: pid_t = 0,
};

pub const ProcEvent = struct {
    // The CPU the event happened on.
    cpu: u32,
    // Nanoseconds since boot.
    timestamp_ns: u64,
    // The connector's sequence number, counted separately for each CPU.
    seq: u32,
    data: Data,

    pub const Data = union(enum) {
        // The kernel's answer to a listen or ignore request: 0 or an errno.
        ack: u32,
        fork: Fork,
        exec: Exec,
        uid: Uid,
        gid: Gid,
        sid: Sid,
        ptrace: Ptrace,
        comm: Comm,
        coredump: Coredump,
        exit: Exit,
        // An event type this module does not decode; the value is its
        // `what`.
        unknown: u32,
    };

    // The thread the event is about; for a fork, the parent. Null for
    // events that are not about a task.
    pub fn pid(self: *const ProcEvent) ?pid_t {
        return switch (self.data) {
            .ack, .unknown => null,
            .fork => |e| e.parent_pid,
            inline else => |e| e.process_pid,
        };
    }

    // The process (thread group) the event is about; for a fork, the
    // parent. Null for events that are not about a task.
    pub fn tgid(self: *const ProcEvent) ?pid_t {
        return switch (self.data) {
            .ack, .unknown => null,
            .fork => |e| e.parent_tgid,
            inline else => |e| e.process_tgid,
        };
    }
};

// Fill `req` with the connector header and the data of a control message
// that turns the delivery of process events to the sending socket on
// (PROC_CN_MCAST_LISTEN) or off (PROC_CN_MCAST_IGNORE). `req` must have been
// initialized with message type NLMSG_DONE, which is what the connector
// uses for all its messages.
//
// With `events` null the message has the short form every kernel accepts and
// selects all events. A mask of PROC_EVENT_* bits selects only those events;
// that form needs Linux 6.6, older kernels ignore the whole message.
pub fn buildControlRequest(req: *nl.NetlinkRequest, mcast_op: u32, events: ?u32) void {
    const input = ProcInput{ .mcast_op = mcast_op, .event_type = events orelse 0 };
    const data = if (events == null)
        std.mem.asBytes(&input.mcast_op)
    else
        std.mem.asBytes(&input);

    const msg = CnMsg{
        .id = .{ .idx = CN_IDX_PROC, .val = CN_VAL_PROC },
        .len = @intCast(data.len),
    };
    req.addData(std.mem.asBytes(&msg));
    req.addData(data);
}

fn payload(comptime T: type, data: []const u8) ?T {
    if (data.len < @sizeOf(T)) return null;
    return nl.bytesAsValue(T, data);
}

// Decode the payload of one connector message (struct cn_msg followed by
// struct proc_event). Returns null for a message of another connector
// channel, and for one too short for its headers or its event type.
pub fn parseProcEventMsg(data: []const u8) ?ProcEvent {
    const cn = payload(CnMsg, data) orelse return null;
    if (cn.id.idx != CN_IDX_PROC or cn.id.val != CN_VAL_PROC) return null;

    const rest = data[@sizeOf(CnMsg)..];
    if (cn.len > rest.len) return null;
    const event = rest[0..cn.len];
    const header = payload(ProcEventHeader, event) orelse return null;
    const body = event[@sizeOf(ProcEventHeader)..];

    const decoded: ProcEvent.Data = switch (header.what) {
        PROC_EVENT_NONE => .{ .ack = payload(u32, body) orelse return null },
        PROC_EVENT_FORK => .{ .fork = payload(Fork, body) orelse return null },
        PROC_EVENT_EXEC => .{ .exec = payload(Exec, body) orelse return null },
        PROC_EVENT_UID => .{ .uid = payload(Uid, body) orelse return null },
        PROC_EVENT_GID => .{ .gid = payload(Gid, body) orelse return null },
        PROC_EVENT_SID => .{ .sid = payload(Sid, body) orelse return null },
        PROC_EVENT_PTRACE => .{ .ptrace = payload(Ptrace, body) orelse return null },
        PROC_EVENT_COMM => .{ .comm = payload(Comm, body) orelse return null },
        PROC_EVENT_COREDUMP => .{ .coredump = payload(Coredump, body) orelse return null },
        PROC_EVENT_EXIT => .{ .exit = payload(Exit, body) orelse return null },
        else => .{ .unknown = header.what },
    };
    return .{
        .cpu = header.cpu,
        .timestamp_ns = header.timestamp_ns,
        .seq = cn.seq,
        .data = decoded,
    };
}

pub const SubscribeError = error{
    // The kernel has no connector support in the calling thread's network
    // namespace: it only exists in the initial one, and may be a module
    // (cn) that is not loaded.
    SocketOpenFailed,
    BindFailed,
    GetSockNameFailed,
    MembershipFailed,
    SendFailed,
};

pub const NextError = error{
    // The kernel dropped events because the socket buffer was full. The
    // subscription keeps working, but events were lost.
    Overrun,
    // An event did not fit the receive buffer and was dropped.
    MessageTruncated,
    // The kernel reported an error on the subscription socket.
    NetlinkError,
    RecvFailed,
};

pub const Options = struct {
    // Mask of PROC_EVENT_* bits to receive; null for all events.
    // PROC_EVENT_NONZERO_EXIT selects the exit events of processes that
    // failed, PROC_EVENT_EXIT all exit events. With a mask the kernel does
    // not deliver the acknowledgement of the listen request. A mask needs
    // Linux 6.6: an older kernel ignores the request and delivers nothing.
    events: ?u32 = null,
};

// A socket subscribed to process events. It holds its receive buffer and
// must not be copied while in use.
pub const Subscription = struct {
    sock: nl.NetlinkSocket,
    buf: [8192]u8 = undefined,
    // The unread part of the last datagram.
    pending: nl.MessageIterator = .{ .buf = &.{} },

    // Start listening. Without an event mask the kernel acknowledges with
    // an `ack` event, which is the first event `next` returns; its value is
    // 0 on success and EPERM when the caller may not listen.
    pub fn open(options: Options) SubscribeError!Subscription {
        const sock = nl.NetlinkSocket.open(NETLINK_CONNECTOR) catch |err| return switch (err) {
            error.BindFailed => error.BindFailed,
            error.GetSockNameFailed => error.GetSockNameFailed,
            else => error.SocketOpenFailed,
        };
        return fromSocket(sock, options);
    }

    // Start listening on a NETLINK_CONNECTOR socket the caller opened, for
    // example in the initial network namespace while running in another.
    // Takes ownership of the socket, also when it fails.
    pub fn fromSocket(socket: nl.NetlinkSocket, options: Options) SubscribeError!Subscription {
        var sock = socket;
        errdefer sock.close();
        sock.addMembership(CN_IDX_PROC) catch return error.MembershipFailed;
        try control(&sock, PROC_CN_MCAST_LISTEN, options.events);
        return .{ .sock = sock };
    }

    fn control(sock: *nl.NetlinkSocket, mcast_op: u32, events: ?u32) error{SendFailed}!void {
        var req = nl.NetlinkRequest.init(nl.NLMSG_DONE, 0);
        buildControlRequest(&req, mcast_op, events);
        req.hdr.seq = sock.getNextSeq();
        req.hdr.pid = sock.sa.pid;
        var buf: [@sizeOf(nl.NlMsgHdr) + @sizeOf(CnMsg) + @sizeOf(ProcInput)]u8 = undefined;
        const len = req.serialize(&buf);
        sock.send(buf[0..len]) catch return error.SendFailed;
    }

    // Stop listening and close the socket.
    pub fn close(self: *Subscription) void {
        // Kernels before Linux 6.6 count listeners globally and keep
        // generating events until each one has signed off.
        control(&self.sock, PROC_CN_MCAST_IGNORE, null) catch {};
        self.sock.close();
    }

    // The socket, for use with the caller's own poll or epoll loop. When it
    // is readable, `next` does not block.
    pub fn fd(self: *const Subscription) linux.fd_t {
        return self.sock.fd;
    }

    // Block until the next event and return it.
    pub fn next(self: *Subscription) NextError!ProcEvent {
        return (try self.nextTimeout(null)).?;
    }

    // Like `next`, but gives up after `timeout_ms` milliseconds without an
    // event and returns null. A timeout of 0 only returns what is already
    // queued.
    pub fn nextTimeout(self: *Subscription, timeout_ms: ?u31) NextError!?ProcEvent {
        while (true) {
            while (self.pending.next()) |msg| {
                switch (msg.type_) {
                    nl.NLMSG_NOOP => continue,
                    nl.NLMSG_ERROR => return error.NetlinkError,
                    nl.NLMSG_OVERRUN => return error.Overrun,
                    else => {},
                }
                if (parseProcEventMsg(msg.data)) |event| return event;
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
