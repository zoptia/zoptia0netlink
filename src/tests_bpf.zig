const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const nl = @import("nl.zig");
const types = @import("types.zig");
const link = @import("link.zig");
const netns = @import("netns.zig");
const bpf = @import("bpf.zig");

const little_endian = @import("builtin").target.cpu.arch.endian() == .little;

test "bpf struct layout" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(bpf.Insn));
    try testing.expectEqual(@as(usize, 0), @offsetOf(bpf.Insn, "code"));
    try testing.expectEqual(@as(usize, 1), @offsetOf(bpf.Insn, "regs"));
    try testing.expectEqual(@as(usize, 2), @offsetOf(bpf.Insn, "off"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(bpf.Insn, "imm"));

    try testing.expectEqual(@as(usize, 64), @sizeOf(bpf.ProgLoadAttr));
    try testing.expectEqual(@as(usize, 0), @offsetOf(bpf.ProgLoadAttr, "prog_type"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(bpf.ProgLoadAttr, "insn_cnt"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(bpf.ProgLoadAttr, "insns"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(bpf.ProgLoadAttr, "license"));
    try testing.expectEqual(@as(usize, 24), @offsetOf(bpf.ProgLoadAttr, "log_level"));
    try testing.expectEqual(@as(usize, 28), @offsetOf(bpf.ProgLoadAttr, "log_size"));
    try testing.expectEqual(@as(usize, 32), @offsetOf(bpf.ProgLoadAttr, "log_buf"));
    try testing.expectEqual(@as(usize, 40), @offsetOf(bpf.ProgLoadAttr, "kern_version"));
    try testing.expectEqual(@as(usize, 44), @offsetOf(bpf.ProgLoadAttr, "prog_flags"));
    try testing.expectEqual(@as(usize, 48), @offsetOf(bpf.ProgLoadAttr, "prog_name"));
}

test "bpf constants" {
    try testing.expectEqual(@as(u32, 5), bpf.BPF_PROG_LOAD);
    try testing.expectEqual(@as(u32, 0), @backingInt(bpf.ProgType.unspec));
    try testing.expectEqual(@as(u32, 1), @backingInt(bpf.ProgType.socket_filter));
    try testing.expectEqual(@as(u32, 3), @backingInt(bpf.ProgType.sched_cls));
    try testing.expectEqual(@as(u32, 4), @backingInt(bpf.ProgType.sched_act));
    try testing.expectEqual(@as(u32, 6), @backingInt(bpf.ProgType.xdp));
    try testing.expectEqual(@as(u32, 12), @backingInt(bpf.ProgType.lwt_xmit));
    try testing.expectEqual(@as(u32, 19), @backingInt(bpf.ProgType.lwt_seg6local));
    try testing.expectEqual(@as(u32, 26), @backingInt(bpf.ProgType.tracing));
    try testing.expectEqual(@as(u32, 30), @backingInt(bpf.ProgType.sk_lookup));
    try testing.expectEqual(@as(u32, 32), @backingInt(bpf.ProgType.netfilter));
    try testing.expectEqual(@as(u32, 2), bpf.XDP_PASS);
    try testing.expectEqual(@as(u32, 1), bpf.XDP_DROP);
    try testing.expectEqual(@as(u8, 0xb7), bpf.BPF_ALU64 | bpf.BPF_MOV | bpf.BPF_K);
    try testing.expectEqual(@as(u8, 0x95), bpf.BPF_JMP | bpf.BPF_EXIT);
}

test "simple program: exact bytes" {
    const insns = bpf.simpleProgram(2);
    const expected = [_]u8{
        0xb7, 0x00, 0, 0, 2, 0, 0, 0, // r0 = 2
        0x95, 0x00, 0, 0, 0, 0, 0, 0, // exit
    };
    if (!little_endian) return error.SkipZigTest;
    try testing.expectEqualSlices(u8, &expected, std.mem.sliceAsBytes(&insns));

    // The same instructions as 64-bit words.
    const words = std.mem.bytesAsSlice(u64, std.mem.sliceAsBytes(&insns));
    try testing.expectEqual(@as(u64, 0x00000000000000b7 | (2 << 32)), words[0]);
    try testing.expectEqual(@as(u64, 0x0000000000000095), words[1]);

    const all_ones = bpf.simpleProgram(0xffffffff);
    try testing.expectEqual(@as(i32, -1), all_ones[0].imm);
    try testing.expectEqualSlices(u8, &.{ 0xb7, 0, 0, 0, 0xff, 0xff, 0xff, 0xff }, std.mem.asBytes(&all_ones[0]));
}

test "instruction encoding" {
    const mov = bpf.Insn.movImm(3, 7);
    try testing.expectEqual(@as(u8, 0xb7), mov.code);
    // The destination is the first bit field, which big-endian machines keep
    // in the high bits.
    try testing.expectEqual(@as(u8, if (little_endian) 0x03 else 0x30), mov.regs);
    try testing.expectEqual(@as(i16, 0), mov.off);
    try testing.expectEqual(@as(i32, 7), mov.imm);
    try testing.expectEqual(bpf.Insn{ .code = 0x95 }, bpf.Insn.exit());
}

test "program load attributes" {
    const insns = bpf.simpleProgram(0);
    var log: [128]u8 = undefined;

    const quiet = bpf.buildProgLoadAttr(.xdp, &insns, "GPL", &.{});
    try testing.expectEqual(@as(u32, 6), quiet.prog_type);
    try testing.expectEqual(@as(u32, 2), quiet.insn_cnt);
    try testing.expectEqual(@as(u64, @intFromPtr(&insns)), quiet.insns);
    try testing.expect(quiet.license != 0);
    try testing.expectEqual(@as(u32, 0), quiet.log_level);
    try testing.expectEqual(@as(u32, 0), quiet.log_size);
    try testing.expectEqual(@as(u64, 0), quiet.log_buf);
    try testing.expectEqual(@as(u32, 0), quiet.kern_version);
    try testing.expectEqual(@as(u32, 0), quiet.prog_flags);
    try testing.expectEqual(@as([16]u8, @splat(0)), quiet.prog_name);

    const verbose = bpf.buildProgLoadAttr(.sched_cls, insns[0..1], "GPL", &log);
    try testing.expectEqual(@as(u32, 3), verbose.prog_type);
    try testing.expectEqual(@as(u32, 1), verbose.insn_cnt);
    try testing.expectEqual(@as(u32, 1), verbose.log_level);
    try testing.expectEqual(@as(u32, 128), verbose.log_size);
    try testing.expectEqual(@as(u64, @intFromPtr(&log)), verbose.log_buf);
}

test "an empty program is rejected before the kernel sees it" {
    try testing.expectError(error.InvalidProgram, bpf.progLoad(.xdp, &.{}, "GPL", &.{}));
}

test "kernel: loading without privilege" {
    if (linux.getuid() == 0) return error.SkipZigTest;
    // Either unprivileged loading is disabled, or the kernel allows socket
    // filters to everyone.
    if (bpf.loadSimpleBpf(.socket_filter, 0)) |fd| {
        try testing.expect(fd >= 0);
        _ = linux.close(fd);
    } else |err| switch (err) {
        error.PermissionDenied, error.Unsupported => {},
        else => return err,
    }
    // Network program types always need privilege.
    if (bpf.loadSimpleBpf(.xdp, bpf.XDP_PASS)) |fd| {
        _ = linux.close(fd);
        return error.TestUnexpectedResult;
    } else |err| switch (err) {
        error.PermissionDenied, error.Unsupported => {},
        else => return err,
    }
}

fn loadOrSkip(prog_type: bpf.ProgType, ret: u32) !linux.fd_t {
    return bpf.loadSimpleBpf(prog_type, ret) catch |err| switch (err) {
        error.PermissionDenied, error.Unsupported => error.SkipZigTest,
        else => err,
    };
}

test "integration: load simple programs" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    const prog_types = [_]bpf.ProgType{ .socket_filter, .sched_cls, .sched_act, .xdp };
    var fds: [prog_types.len]linux.fd_t = undefined;
    for (prog_types, 0..) |prog_type, i| {
        fds[i] = try loadOrSkip(prog_type, 1);
        try testing.expect(fds[i] > 2);
        for (fds[0..i]) |earlier| try testing.expect(earlier != fds[i]);
        // The descriptor is close-on-exec and refers to a BPF program.
        try testing.expect(linux.fcntl(fds[i], linux.F.GETFD, 0) & linux.FD_CLOEXEC != 0);
        var target: [64]u8 = undefined;
        var path: [64]u8 = undefined;
        const fd_path = try std.mem.printSentinel(&path, "/proc/self/fd/{d}", .{fds[i]}, 0);
        const n = linux.readlink(fd_path, &target, target.len);
        if (linux.errno(n) == .SUCCESS) try testing.expectEqualStrings("anon_inode:bpf-prog", target[0..n]);
    }
    for (fds) |fd| try testing.expectEqual(@as(usize, 0), linux.close(fd));
}

test "integration: the verifier's verdict is reported" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    const probe = try loadOrSkip(.xdp, bpf.XDP_PASS);
    _ = linux.close(probe);

    var log: [4096]u8 = undefined;

    // A program that falls off its end.
    const no_exit = [_]bpf.Insn{bpf.Insn.movImm(0, 0)};
    try testing.expectError(error.InvalidProgram, bpf.progLoad(.xdp, &no_exit, "GPL", &log));
    try testing.expect(std.mem.sliceTo(&log, 0).len > 0);

    // A program that returns without setting r0.
    const no_result = [_]bpf.Insn{bpf.Insn.exit()};
    try testing.expectError(error.InvalidProgram, bpf.progLoad(.xdp, &no_result, "GPL", &log));
    try testing.expect(std.mem.find(u8, std.mem.sliceTo(&log, 0), "R0") != null);
    try testing.expectError(error.InvalidProgram, bpf.progLoad(.xdp, &no_result, "GPL", &.{}));

    // An unknown program type.
    const good = bpf.simpleProgram(0);
    try testing.expectError(error.InvalidProgram, bpf.progLoad(@fromBackingInt(9999), &good, "GPL", &.{}));

    // A valid program with a log buffer loads, and the log is a string.
    const fd = try bpf.progLoad(.xdp, &good, "GPL", &log);
    _ = linux.close(fd);
    try testing.expect(std.mem.findScalar(u8, &log, 0) != null);
}

test "integration: attach a loaded program as XDP" {
    if (std.os.linux.getuid() != 0) return error.SkipZigTest;
    const prog = try loadOrSkip(.xdp, bpf.XDP_PASS);
    defer _ = linux.close(prog);

    // A fresh namespace keeps the device out of the test runner's.
    const ns = try netns.create();
    defer netns.close(ns);
    var sock = try netns.openSocketAt(ns, nl.NETLINK_ROUTE);
    defer sock.close();

    var attrs = types.LinkAttrs{};
    attrs.setName("zt_bpf_xdp");
    attrs.link_type = .dummy;
    link.linkAdd(&sock, &attrs) catch return error.SkipZigTest;
    const index = (try link.linkByName(&sock, "zt_bpf_xdp")).index;

    const before = try link.linkByIndex(&sock, index);
    try testing.expect(before.xdp == null or !before.xdp.?.attached);

    try link.linkSetXdpFd(&sock, index, prog);
    const attached = (try link.linkByIndex(&sock, index)).xdp.?;
    try testing.expect(attached.attached);
    try testing.expect(attached.prog_id != 0);

    // A socket filter is not accepted as XDP program.
    const wrong = try bpf.loadSimpleBpf(.socket_filter, 0);
    defer _ = linux.close(wrong);
    try link.linkSetXdpFd(&sock, index, -1);
    try testing.expectError(error.NetlinkError, link.linkSetXdpFd(&sock, index, wrong));

    const after = try link.linkByIndex(&sock, index);
    try testing.expect(after.xdp == null or !after.xdp.?.attached);
}
