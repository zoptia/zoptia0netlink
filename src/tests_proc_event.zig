const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const proc_event = @import("proc_event.zig");
const sockopt = @import("sockopt.zig");
const ProcEvent = proc_event.ProcEvent;

const little_endian = @import("builtin").target.cpu.arch.endian() == .little;

// --- Layout and constants ---------------------------------------------------

test "connector struct layout" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(proc_event.CbId));
    try testing.expectEqual(@as(usize, 20), @sizeOf(proc_event.CnMsg));
    try testing.expectEqual(@as(usize, 0), @offsetOf(proc_event.CnMsg, "id"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.CnMsg, "seq"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(proc_event.CnMsg, "ack"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(proc_event.CnMsg, "len"));
    try testing.expectEqual(@as(usize, 18), @offsetOf(proc_event.CnMsg, "flags"));

    try testing.expectEqual(@as(usize, 8), @sizeOf(proc_event.ProcInput));
    try testing.expectEqual(@as(usize, 4), @offsetOf(proc_event.ProcInput, "event_type"));

    try testing.expectEqual(@as(usize, 16), @sizeOf(proc_event.ProcEventHeader));
    try testing.expectEqual(@as(usize, 4), @offsetOf(proc_event.ProcEventHeader, "cpu"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.ProcEventHeader, "timestamp_ns"));
}

test "event payload layout" {
    try testing.expectEqual(@as(usize, 16), @sizeOf(proc_event.Fork));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.Fork, "child_pid"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(proc_event.Fork, "child_tgid"));
    try testing.expectEqual(@as(usize, 8), @sizeOf(proc_event.Exec));
    try testing.expectEqual(@as(usize, 16), @sizeOf(proc_event.Uid));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.Uid, "ruid"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(proc_event.Uid, "euid"));
    try testing.expectEqual(@as(usize, 16), @sizeOf(proc_event.Gid));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.Gid, "rgid"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(proc_event.Gid, "egid"));
    try testing.expectEqual(@as(usize, 8), @sizeOf(proc_event.Sid));
    try testing.expectEqual(@as(usize, 16), @sizeOf(proc_event.Ptrace));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.Ptrace, "tracer_pid"));
    try testing.expectEqual(@as(usize, 24), @sizeOf(proc_event.Comm));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.Comm, "comm"));
    try testing.expectEqual(@as(usize, 16), @sizeOf(proc_event.Coredump));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.Coredump, "parent_pid"));
    try testing.expectEqual(@as(usize, 24), @sizeOf(proc_event.Exit));
    try testing.expectEqual(@as(usize, 8), @offsetOf(proc_event.Exit, "exit_code"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(proc_event.Exit, "exit_signal"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(proc_event.Exit, "parent_pid"));
    try testing.expectEqual(@as(usize, 20), @offsetOf(proc_event.Exit, "parent_tgid"));
}

test "connector constants" {
    try testing.expectEqual(@as(u32, 11), proc_event.NETLINK_CONNECTOR);
    try testing.expectEqual(@as(u32, 1), proc_event.CN_IDX_PROC);
    try testing.expectEqual(@as(u32, 1), proc_event.CN_VAL_PROC);
    try testing.expectEqual(@as(u32, 1), proc_event.PROC_CN_MCAST_LISTEN);
    try testing.expectEqual(@as(u32, 2), proc_event.PROC_CN_MCAST_IGNORE);
    try testing.expectEqual(@as(u32, 0x00000000), proc_event.PROC_EVENT_NONE);
    try testing.expectEqual(@as(u32, 0x00000001), proc_event.PROC_EVENT_FORK);
    try testing.expectEqual(@as(u32, 0x00000002), proc_event.PROC_EVENT_EXEC);
    try testing.expectEqual(@as(u32, 0x00000004), proc_event.PROC_EVENT_UID);
    try testing.expectEqual(@as(u32, 0x00000040), proc_event.PROC_EVENT_GID);
    try testing.expectEqual(@as(u32, 0x00000080), proc_event.PROC_EVENT_SID);
    try testing.expectEqual(@as(u32, 0x00000100), proc_event.PROC_EVENT_PTRACE);
    try testing.expectEqual(@as(u32, 0x00000200), proc_event.PROC_EVENT_COMM);
    try testing.expectEqual(@as(u32, 0x20000000), proc_event.PROC_EVENT_NONZERO_EXIT);
    try testing.expectEqual(@as(u32, 0x40000000), proc_event.PROC_EVENT_COREDUMP);
    try testing.expectEqual(@as(u32, 0x80000000), proc_event.PROC_EVENT_EXIT);
    try testing.expectEqual(@as(u32, 0xe00003c7), proc_event.PROC_EVENT_ALL);
}

// --- Control requests -------------------------------------------------------

test "listen request: exact bytes" {
    if (!little_endian) return error.SkipZigTest;
    var req = nl.NetlinkRequest.init(nl.NLMSG_DONE, 0);
    proc_event.buildControlRequest(&req, proc_event.PROC_CN_MCAST_LISTEN, null);
    req.hdr.seq = 5;
    req.hdr.pid = 0x1234;
    var buf: [64]u8 = undefined;
    const expected = [_]u8{
        40, 0, 0, 0, // nlmsg_len
        3, 0, // NLMSG_DONE
        1, 0, // NLM_F_REQUEST
        5, 0, 0, 0, // seq
        0x34, 0x12, 0, 0, // port id
        1, 0, 0, 0, // cb_id.idx = CN_IDX_PROC
        1, 0, 0, 0, // cb_id.val = CN_VAL_PROC
        0, 0, 0, 0, // seq
        0, 0, 0, 0, // ack
        4, 0, // len
        0, 0, // flags
        1, 0, 0, 0, // PROC_CN_MCAST_LISTEN
    };
    try testing.expectEqualSlices(u8, &expected, buf[0..req.serialize(&buf)]);
}

test "ignore request: exact bytes" {
    if (!little_endian) return error.SkipZigTest;
    var req = nl.NetlinkRequest.init(nl.NLMSG_DONE, 0);
    proc_event.buildControlRequest(&req, proc_event.PROC_CN_MCAST_IGNORE, null);
    const expected = [_]u8{
        1, 0, 0, 0, 1, 0, 0, 0, // cb_id
        0, 0, 0, 0, 0, 0, 0, 0, // seq, ack
        4, 0, 0, 0, // len, flags
        2, 0, 0, 0, // PROC_CN_MCAST_IGNORE
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
}

test "listen request with an event mask: exact bytes" {
    if (!little_endian) return error.SkipZigTest;
    var req = nl.NetlinkRequest.init(nl.NLMSG_DONE, 0);
    proc_event.buildControlRequest(&req, proc_event.PROC_CN_MCAST_LISTEN, proc_event.PROC_EVENT_EXIT | proc_event.PROC_EVENT_FORK);
    const expected = [_]u8{
        1, 0, 0, 0, 1, 0, 0, 0, // cb_id
        0, 0, 0, 0, 0, 0, 0, 0, // seq, ack
        8, 0, 0, 0, // len, flags
        1, 0, 0, 0, // PROC_CN_MCAST_LISTEN
        0x01, 0, 0, 0x80, // event mask
    };
    try testing.expectEqualSlices(u8, &expected, req.data_buf[0..req.data_len]);
    try testing.expect(!req.overflowed);

    // A mask of zero is still sent in the long form.
    var zero = nl.NetlinkRequest.init(nl.NLMSG_DONE, 0);
    proc_event.buildControlRequest(&zero, proc_event.PROC_CN_MCAST_LISTEN, 0);
    try testing.expectEqual(@as(u32, 28), zero.data_len);
}

// --- Parser -----------------------------------------------------------------

const cn_len = @sizeOf(proc_event.CnMsg);
const header_len = @sizeOf(proc_event.ProcEventHeader);
// The kernel always sends the whole struct proc_event, whatever the event.
const kernel_event_len = header_len + 24;

// Build a connector message the way the kernel does: cn_msg, the event
// header, the event specific bytes, and zero padding up to the full size of
// struct proc_event.
fn buildMsg(buf: *[128]u8, what: u32, body: []const u8) []u8 {
    buf.* = @splat(0);
    const cn = proc_event.CnMsg{
        .id = .{ .idx = proc_event.CN_IDX_PROC, .val = proc_event.CN_VAL_PROC },
        .seq = 9001,
        .len = kernel_event_len,
    };
    buf[0..cn_len].* = std.mem.asBytes(&cn).*;
    const header = proc_event.ProcEventHeader{ .what = what, .cpu = 3, .timestamp_ns = 0x1122334455667788 };
    buf[cn_len..][0..header_len].* = std.mem.asBytes(&header).*;
    @memcpy(buf[cn_len + header_len ..][0..body.len], body);
    return buf[0 .. cn_len + kernel_event_len];
}

fn setCnLen(msg: []u8, len: u16) void {
    std.mem.writeInt(u16, msg[16..18], len, .native);
}

fn parseOne(what: u32, body: []const u8) !ProcEvent {
    var buf: [128]u8 = undefined;
    const event = proc_event.parseProcEventMsg(buildMsg(&buf, what, body)) orelse return error.NotParsed;
    try testing.expectEqual(@as(u32, 3), event.cpu);
    try testing.expectEqual(@as(u64, 0x1122334455667788), event.timestamp_ns);
    try testing.expectEqual(@as(u32, 9001), event.seq);
    return event;
}

// Every length shorter than what the event type needs is rejected, by the
// length of the buffer as well as by the length the connector header claims.
fn expectTruncationRejected(what: u32, body: []const u8) !void {
    var buf: [128]u8 = undefined;
    const needed = cn_len + header_len + body.len;
    for (0..needed) |len| {
        const msg = buildMsg(&buf, what, body);
        try testing.expect(proc_event.parseProcEventMsg(msg[0..len]) == null);
        if (len >= cn_len) {
            setCnLen(msg, @intCast(len - cn_len));
            try testing.expect(proc_event.parseProcEventMsg(msg) == null);
        }
    }
    // Exactly long enough is accepted, without the kernel's padding.
    const msg = buildMsg(&buf, what, body);
    setCnLen(msg, @intCast(header_len + body.len));
    try testing.expect(proc_event.parseProcEventMsg(msg[0..needed]) != null);
}

test "parse fork event" {
    const wire = proc_event.Fork{ .parent_pid = 100, .parent_tgid = 99, .child_pid = 201, .child_tgid = 200 };
    const event = try parseOne(proc_event.PROC_EVENT_FORK, std.mem.asBytes(&wire));
    try testing.expectEqual(wire, event.data.fork);
    try testing.expectEqual(@as(?linux.pid_t, 100), event.pid());
    try testing.expectEqual(@as(?linux.pid_t, 99), event.tgid());
    try expectTruncationRejected(proc_event.PROC_EVENT_FORK, std.mem.asBytes(&wire));
}

test "parse fork event: exact bytes" {
    if (!little_endian) return error.SkipZigTest;
    const msg = [_]u8{
        1, 0, 0, 0, 1, 0, 0, 0, // cb_id
        0x2a, 0, 0, 0, // seq
        0, 0, 0, 0, // ack
        40, 0, 0, 0, // len, flags
        1, 0, 0, 0, // what = PROC_EVENT_FORK
        2, 0, 0, 0, // cpu
        0x10, 0x20, 0, 0, 0, 0, 0, 0, // timestamp
        0x0a, 0, 0, 0, // parent_pid
        0x0b, 0, 0, 0, // parent_tgid
        0x0c, 0, 0, 0, // child_pid
        0x0d, 0, 0, 0, // child_tgid
        0, 0, 0, 0, 0, 0, 0, 0, // rest of the union
    };
    const event = proc_event.parseProcEventMsg(&msg).?;
    try testing.expectEqual(@as(u32, 42), event.seq);
    try testing.expectEqual(@as(u32, 2), event.cpu);
    try testing.expectEqual(@as(u64, 0x2010), event.timestamp_ns);
    try testing.expectEqual(proc_event.Fork{ .parent_pid = 10, .parent_tgid = 11, .child_pid = 12, .child_tgid = 13 }, event.data.fork);
}

test "parse exec event" {
    const wire = proc_event.Exec{ .process_pid = 321, .process_tgid = 320 };
    const event = try parseOne(proc_event.PROC_EVENT_EXEC, std.mem.asBytes(&wire));
    try testing.expectEqual(wire, event.data.exec);
    try testing.expectEqual(@as(?linux.pid_t, 321), event.pid());
    try testing.expectEqual(@as(?linux.pid_t, 320), event.tgid());
    try expectTruncationRejected(proc_event.PROC_EVENT_EXEC, std.mem.asBytes(&wire));
}

test "parse uid and gid events" {
    const uid = proc_event.Uid{ .process_pid = 5, .process_tgid = 4, .ruid = 1000, .euid = 0 };
    const uid_event = try parseOne(proc_event.PROC_EVENT_UID, std.mem.asBytes(&uid));
    try testing.expectEqual(uid, uid_event.data.uid);
    try testing.expectEqual(@as(?linux.pid_t, 4), uid_event.tgid());
    try expectTruncationRejected(proc_event.PROC_EVENT_UID, std.mem.asBytes(&uid));

    const gid = proc_event.Gid{ .process_pid = 7, .process_tgid = 6, .rgid = 0xfffffffe, .egid = 100 };
    const gid_event = try parseOne(proc_event.PROC_EVENT_GID, std.mem.asBytes(&gid));
    try testing.expectEqual(gid, gid_event.data.gid);
    try testing.expectEqual(@as(?linux.pid_t, 7), gid_event.pid());
    try expectTruncationRejected(proc_event.PROC_EVENT_GID, std.mem.asBytes(&gid));
}

test "parse sid event" {
    const wire = proc_event.Sid{ .process_pid = 77, .process_tgid = 76 };
    const event = try parseOne(proc_event.PROC_EVENT_SID, std.mem.asBytes(&wire));
    try testing.expectEqual(wire, event.data.sid);
    try testing.expectEqual(@as(?linux.pid_t, 76), event.tgid());
    try expectTruncationRejected(proc_event.PROC_EVENT_SID, std.mem.asBytes(&wire));
}

test "parse ptrace event" {
    const wire = proc_event.Ptrace{ .process_pid = 11, .process_tgid = 10, .tracer_pid = 21, .tracer_tgid = 20 };
    const event = try parseOne(proc_event.PROC_EVENT_PTRACE, std.mem.asBytes(&wire));
    try testing.expectEqual(wire, event.data.ptrace);
    try testing.expectEqual(@as(?linux.pid_t, 11), event.pid());
    try expectTruncationRejected(proc_event.PROC_EVENT_PTRACE, std.mem.asBytes(&wire));
}

test "parse comm event" {
    var wire = proc_event.Comm{ .process_pid = 31, .process_tgid = 30 };
    @memcpy(wire.comm[0..6], "worker");
    const event = try parseOne(proc_event.PROC_EVENT_COMM, std.mem.asBytes(&wire));
    try testing.expectEqualStrings("worker", event.data.comm.name());
    try testing.expectEqual(@as(?linux.pid_t, 30), event.tgid());
    try expectTruncationRejected(proc_event.PROC_EVENT_COMM, std.mem.asBytes(&wire));

    // A name that fills the field has no terminator.
    wire.comm = "0123456789abcdef".*;
    const full = try parseOne(proc_event.PROC_EVENT_COMM, std.mem.asBytes(&wire));
    try testing.expectEqualStrings("0123456789abcdef", full.data.comm.name());

    wire.comm = @splat(0);
    const empty = try parseOne(proc_event.PROC_EVENT_COMM, std.mem.asBytes(&wire));
    try testing.expectEqualStrings("", empty.data.comm.name());
}

test "parse coredump event" {
    const wire = proc_event.Coredump{ .process_pid = 41, .process_tgid = 40, .parent_pid = 2, .parent_tgid = 1 };
    const event = try parseOne(proc_event.PROC_EVENT_COREDUMP, std.mem.asBytes(&wire));
    try testing.expectEqual(wire, event.data.coredump);
    try testing.expectEqual(@as(?linux.pid_t, 40), event.tgid());
    try expectTruncationRejected(proc_event.PROC_EVENT_COREDUMP, std.mem.asBytes(&wire));
}

test "parse exit event" {
    const wire = proc_event.Exit{
        .process_pid = 51,
        .process_tgid = 50,
        .exit_code = 256,
        .exit_signal = 17,
        .parent_pid = 3,
        .parent_tgid = 2,
    };
    const event = try parseOne(proc_event.PROC_EVENT_EXIT, std.mem.asBytes(&wire));
    try testing.expectEqual(wire, event.data.exit);
    try testing.expectEqual(@as(?linux.pid_t, 51), event.pid());
    try testing.expectEqual(@as(?linux.pid_t, 50), event.tgid());
    try expectTruncationRejected(proc_event.PROC_EVENT_EXIT, std.mem.asBytes(&wire));
}

test "parse acknowledgement" {
    const ok = try parseOne(proc_event.PROC_EVENT_NONE, &nl.uint32Attr(0));
    try testing.expectEqual(@as(u32, 0), ok.data.ack);
    try testing.expect(ok.pid() == null);
    try testing.expect(ok.tgid() == null);

    const denied = try parseOne(proc_event.PROC_EVENT_NONE, &nl.uint32Attr(1));
    try testing.expectEqual(@as(u32, 1), denied.data.ack);
    try expectTruncationRejected(proc_event.PROC_EVENT_NONE, &nl.uint32Attr(1));
}

test "parse unknown event type" {
    const event = try parseOne(0x00000400, &.{ 1, 2, 3, 4 });
    try testing.expectEqual(@as(u32, 0x400), event.data.unknown);
    try testing.expect(event.pid() == null);
    try testing.expect(event.tgid() == null);

    // The exit filter bit is not an event of its own.
    const filter_bit = try parseOne(proc_event.PROC_EVENT_NONZERO_EXIT, &.{});
    try testing.expectEqual(proc_event.PROC_EVENT_NONZERO_EXIT, filter_bit.data.unknown);
}

test "parse rejects other connector channels and bad lengths" {
    var buf: [128]u8 = undefined;
    const wire = proc_event.Exec{ .process_pid = 1, .process_tgid = 1 };

    try testing.expect(proc_event.parseProcEventMsg(&.{}) == null);

    // Another connector index, or another value under the process index.
    var msg = buildMsg(&buf, proc_event.PROC_EVENT_EXEC, std.mem.asBytes(&wire));
    try testing.expect(proc_event.parseProcEventMsg(msg) != null);
    std.mem.writeInt(u32, msg[0..4], 2, .native);
    try testing.expect(proc_event.parseProcEventMsg(msg) == null);
    msg = buildMsg(&buf, proc_event.PROC_EVENT_EXEC, std.mem.asBytes(&wire));
    std.mem.writeInt(u32, msg[4..8], 2, .native);
    try testing.expect(proc_event.parseProcEventMsg(msg) == null);

    // The connector header claims more data than the message holds.
    msg = buildMsg(&buf, proc_event.PROC_EVENT_EXEC, std.mem.asBytes(&wire));
    setCnLen(msg, kernel_event_len + 1);
    try testing.expect(proc_event.parseProcEventMsg(msg) == null);
    setCnLen(msg, 0xffff);
    try testing.expect(proc_event.parseProcEventMsg(msg) == null);

    // Bytes behind the claimed length are not part of the event.
    msg = buildMsg(&buf, proc_event.PROC_EVENT_EXIT, std.mem.asBytes(&proc_event.Exit{ .process_pid = 1 }));
    setCnLen(msg, header_len + 8);
    try testing.expect(proc_event.parseProcEventMsg(msg) == null);
}

// --- Kernel -----------------------------------------------------------------

// Open a subscription and consume the kernel's acknowledgement. Skips the
// test where the connector is not available to the caller.
fn openAcknowledged(sub: *proc_event.Subscription, options: proc_event.Options) !void {
    sub.* = proc_event.Subscription.open(options) catch return error.SkipZigTest;
    errdefer sub.close();
    while (true) {
        const event = (try sub.nextTimeout(1000)) orelse return error.SkipZigTest;
        if (event.data != .ack) continue;
        if (event.data.ack != 0) return error.SkipZigTest;
        return;
    }
}

const exec_targets = [_]struct { path: [*:0]const u8, arg0: [*:0]const u8 }{
    .{ .path = "/bin/busybox", .arg0 = "false" },
    .{ .path = "/bin/false", .arg0 = "false" },
    .{ .path = "/usr/bin/false", .arg0 = "false" },
};

const child_comm = "zt_proc_child";
const child_gid = 4242;
const child_uid = 4343;

const ChildPlan = struct {
    // Change name and session before the exec.
    rename: bool = false,
    // Drop to another gid and uid before the exec; needs root.
    change_ids: bool = false,
    // Wait to be killed instead of running `false`.
    wait_for_signal: bool = false,
    // Die of a signal whose default action is a core dump.
    dump_core: bool = false,
    // Exit successfully right away.
    exit_zero: bool = false,
};

// Fork a child that follows `plan`. Everything the child does is a raw
// system call: it never returns into the test runner.
fn spawn(plan: ChildPlan) !linux.pid_t {
    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) return error.ForkFailed;
    if (rc != 0) return @intCast(rc);

    if (plan.exit_zero) linux.exit_group(0);
    if (plan.rename) {
        _ = linux.prctl(@backingInt(linux.PR.SET_NAME), @intFromPtr(@as([*:0]const u8, child_comm)), 0, 0, 0);
        _ = linux.setsid();
    }
    if (plan.change_ids) {
        _ = linux.setgid(child_gid);
        _ = linux.setuid(child_uid);
    }
    if (plan.wait_for_signal) {
        while (true) _ = linux.pause();
    }
    if (plan.dump_core) {
        // No core file is written for a process that is not dumpable; the
        // event is sent all the same.
        _ = linux.prctl(@backingInt(linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
        _ = linux.kill(linux.getpid(), .QUIT);
        linux.exit_group(126);
    }
    const envp = [_:null]?[*:0]const u8{};
    for (exec_targets) |target| {
        const argv = [_:null]?[*:0]const u8{target.arg0};
        _ = linux.execve(target.path, &argv, &envp);
    }
    linux.exit_group(127);
}

fn reap(child: linux.pid_t) u32 {
    var status: i32 = 0;
    while (true) {
        const rc = linux.waitpid(child, &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        return @bitCast(status);
    }
}

// Read events until `match` accepts one; fail after two seconds of silence.
fn expectEvent(sub: *proc_event.Subscription, ctx: anytype, comptime match: fn (@TypeOf(ctx), ProcEvent) bool) !ProcEvent {
    while (true) {
        const event = (try sub.nextTimeout(2000)) orelse return error.EventNotSeen;
        if (match(ctx, event)) return event;
    }
}

const Match = struct {
    parent: linux.pid_t,
    child: linux.pid_t,

    fn forked(self: Match, e: ProcEvent) bool {
        return e.data == .fork and e.data.fork.child_tgid == self.child;
    }
    fn renamed(self: Match, e: ProcEvent) bool {
        return e.data == .comm and e.data.comm.process_tgid == self.child;
    }
    fn newSession(self: Match, e: ProcEvent) bool {
        return e.data == .sid and e.data.sid.process_tgid == self.child;
    }
    fn gidChanged(self: Match, e: ProcEvent) bool {
        return e.data == .gid and e.data.gid.process_tgid == self.child;
    }
    fn uidChanged(self: Match, e: ProcEvent) bool {
        return e.data == .uid and e.data.uid.process_tgid == self.child;
    }
    fn executed(self: Match, e: ProcEvent) bool {
        return e.data == .exec and e.data.exec.process_tgid == self.child;
    }
    fn traced(self: Match, e: ProcEvent) bool {
        return e.data == .ptrace and e.data.ptrace.process_tgid == self.child;
    }
    fn dumped(self: Match, e: ProcEvent) bool {
        return e.data == .coredump and e.data.coredump.process_tgid == self.child;
    }
    fn exited(self: Match, e: ProcEvent) bool {
        return e.data == .exit and e.data.exit.process_tgid == self.child;
    }
};

// Fork a child that runs `false` and follow it through its life.
fn observeChild(sub: *proc_event.Subscription, plan: ChildPlan) !void {
    const parent = linux.getpid();
    const child = try spawn(plan);
    const status = reap(child);
    // An exit status of 127 means none of the exec targets exists.
    if (status == 127 << 8) return error.SkipZigTest;
    try testing.expectEqual(@as(u32, 1 << 8), status);

    const match = Match{ .parent = parent, .child = child };

    const fork = try expectEvent(sub, match, Match.forked);
    try testing.expectEqual(parent, fork.data.fork.parent_tgid);
    try testing.expectEqual(linux.gettid(), fork.data.fork.parent_pid);
    try testing.expectEqual(child, fork.data.fork.child_pid);
    try testing.expectEqual(@as(?linux.pid_t, parent), fork.tgid());
    try testing.expect(fork.timestamp_ns != 0);

    if (plan.rename) {
        const comm = try expectEvent(sub, match, Match.renamed);
        try testing.expectEqualStrings(child_comm, comm.data.comm.name());
        try testing.expectEqual(child, comm.data.comm.process_pid);
        _ = try expectEvent(sub, match, Match.newSession);
    }
    if (plan.change_ids) {
        const gid = try expectEvent(sub, match, Match.gidChanged);
        try testing.expectEqual(@as(u32, child_gid), gid.data.gid.rgid);
        try testing.expectEqual(@as(u32, child_gid), gid.data.gid.egid);
        const uid = try expectEvent(sub, match, Match.uidChanged);
        try testing.expectEqual(@as(u32, child_uid), uid.data.uid.ruid);
        try testing.expectEqual(@as(u32, child_uid), uid.data.uid.euid);
    }

    const exec = try expectEvent(sub, match, Match.executed);
    try testing.expectEqual(child, exec.data.exec.process_pid);
    try testing.expect(exec.timestamp_ns >= fork.timestamp_ns);

    const exit = try expectEvent(sub, match, Match.exited);
    try testing.expectEqual(child, exit.data.exit.process_pid);
    // `false` exits with status 1.
    try testing.expectEqual(@as(u32, 1 << 8), exit.data.exit.exit_code);
    try testing.expectEqual(@as(u32, @backingInt(linux.SIG.CHLD)), exit.data.exit.exit_signal);
    try testing.expectEqual(parent, exit.data.exit.parent_tgid);
    try testing.expect(exit.timestamp_ns >= exec.timestamp_ns);
}

test "kernel: fork, exec and exit of a child are observed" {
    var sub: proc_event.Subscription = undefined;
    try openAcknowledged(&sub, .{});
    defer sub.close();
    try testing.expect(sub.fd() >= 0);
    try observeChild(&sub, .{ .rename = true });

    // Nothing is queued once the child's events are read and the machine
    // is quiet, or more events of other processes follow; either way a
    // zero timeout does not block.
    while (try sub.nextTimeout(0)) |_| {}
}

// Skips the test where the connector is not available to the caller.
fn requireConnector() !void {
    var probe: proc_event.Subscription = undefined;
    try openAcknowledged(&probe, .{});
    probe.close();
}

test "kernel: an event mask limits what is delivered" {
    try requireConnector();
    var sub = try proc_event.Subscription.open(.{ .events = proc_event.PROC_EVENT_EXIT });
    defer sub.close();

    const child = try spawn(.{});
    const status = reap(child);
    if (status == 127 << 8) return error.SkipZigTest;

    // The child's fork and exec happened before its exit, but only exits
    // arrive; not even the acknowledgement passes the mask.
    while (true) {
        const event = (try sub.nextTimeout(2000)) orelse return error.EventNotSeen;
        try testing.expect(event.data == .exit);
        if (event.data.exit.process_tgid == child) break;
    }
}

test "kernel: a mask for failed processes only" {
    try requireConnector();
    var sub = try proc_event.Subscription.open(.{ .events = proc_event.PROC_EVENT_NONZERO_EXIT });
    defer sub.close();

    const succeeded = try spawn(.{ .exit_zero = true });
    try testing.expectEqual(@as(u32, 0), reap(succeeded));
    const failed = try spawn(.{});
    if (reap(failed) == 127 << 8) return error.SkipZigTest;

    while (true) {
        const event = (try sub.nextTimeout(2000)) orelse return error.EventNotSeen;
        try testing.expect(event.data == .exit);
        try testing.expect(event.data.exit.exit_code != 0);
        try testing.expect(event.data.exit.process_tgid != succeeded);
        if (event.data.exit.process_tgid == failed) break;
    }
}

test "kernel: two subscriptions each receive the events" {
    var first: proc_event.Subscription = undefined;
    try openAcknowledged(&first, .{});
    defer first.close();
    var second: proc_event.Subscription = undefined;
    try openAcknowledged(&second, .{});
    var second_open = true;
    defer if (second_open) second.close();

    const child = try spawn(.{});
    const status = reap(child);
    if (status == 127 << 8) return error.SkipZigTest;
    const match = Match{ .parent = linux.getpid(), .child = child };
    _ = try expectEvent(&first, match, Match.exited);
    _ = try expectEvent(&second, match, Match.exited);

    // Closing one subscription does not silence the other.
    second.close();
    second_open = false;
    const again = try spawn(.{});
    _ = reap(again);
    _ = try expectEvent(&first, Match{ .parent = linux.getpid(), .child = again }, Match.exited);
}

test "integration: every process event type" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sub = try proc_event.Subscription.open(.{});
    defer sub.close();
    const ack = (try sub.nextTimeout(2000)) orelse return error.EventNotSeen;
    try testing.expectEqual(@as(u32, 0), ack.data.ack);

    // fork, comm, sid, gid, uid, exec, exit
    try observeChild(&sub, .{ .rename = true, .change_ids = true });

    // ptrace: attach to a waiting child, then let it die of the kill.
    {
        const child = try spawn(.{ .wait_for_signal = true });
        const match = Match{ .parent = linux.getpid(), .child = child };
        _ = try expectEvent(&sub, match, Match.forked);

        const PTRACE_SEIZE = 0x4206;
        const seize_rc = linux.ptrace(PTRACE_SEIZE, child, 0, 0, 0);
        _ = linux.kill(child, .KILL);
        const status = reap(child);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(seize_rc));
        try testing.expectEqual(@as(u32, @backingInt(linux.SIG.KILL)), status);

        const attached = try expectEvent(&sub, match, Match.traced);
        try testing.expectEqual(linux.getpid(), attached.data.ptrace.tracer_tgid);
        try testing.expectEqual(linux.gettid(), attached.data.ptrace.tracer_pid);
        try testing.expectEqual(child, attached.data.ptrace.process_pid);

        const exit = try expectEvent(&sub, match, Match.exited);
        try testing.expectEqual(@as(u32, @backingInt(linux.SIG.KILL)), exit.data.exit.exit_code);
    }

    // coredump
    {
        const child = try spawn(.{ .dump_core = true });
        const status = reap(child);
        try testing.expectEqual(@as(u32, @backingInt(linux.SIG.QUIT)), status & 0x7f);
        const match = Match{ .parent = linux.getpid(), .child = child };

        const dump = try expectEvent(&sub, match, Match.dumped);
        try testing.expectEqual(child, dump.data.coredump.process_pid);
        try testing.expectEqual(linux.getpid(), dump.data.coredump.parent_tgid);

        const exit = try expectEvent(&sub, match, Match.exited);
        try testing.expectEqual(@as(u32, @backingInt(linux.SIG.QUIT)), exit.data.exit.exit_code & 0x7f);
    }
}

test "integration: a subscription on a caller-provided socket" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    const sock = try nl.NetlinkSocket.open(proc_event.NETLINK_CONNECTOR);
    var sub = try proc_event.Subscription.fromSocket(sock, .{ .events = proc_event.PROC_EVENT_FORK });
    defer sub.close();
    try testing.expectEqual(sock.fd, sub.fd());

    const child = try spawn(.{});
    _ = reap(child);
    while (true) {
        const event = (try sub.nextTimeout(2000)) orelse return error.EventNotSeen;
        try testing.expect(event.data == .fork);
        if (event.data.fork.child_tgid != child) continue;
        try testing.expectEqual(linux.getpid(), event.data.fork.parent_tgid);
        break;
    }
}

test "integration: lost events are reported as an overrun" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    var sub = try proc_event.Subscription.open(.{});
    defer sub.close();

    // The smallest receive buffer the kernel allows.
    try sockopt.setReceiveBufferSize(&sub.sock, 0, false);

    // Each child produces a fork and an exit event; nothing is read
    // meanwhile.
    for (0..64) |_| {
        const child = try spawn(.{ .dump_core = true });
        _ = reap(child);
    }

    var overrun = false;
    var events: usize = 0;
    while (true) {
        const event = sub.nextTimeout(200) catch |err| switch (err) {
            error.Overrun => {
                overrun = true;
                continue;
            },
            else => return err,
        };
        if (event == null) break;
        events += 1;
    }
    try testing.expect(overrun);
    // The subscription keeps delivering after an overrun.
    try testing.expect(events > 0);
    try sockopt.setReceiveBufferSize(&sub.sock, 1 << 20, false);
    const child = try spawn(.{});
    _ = reap(child);
    _ = try expectEvent(&sub, Match{ .parent = linux.getpid(), .child = child }, Match.exited);
}
