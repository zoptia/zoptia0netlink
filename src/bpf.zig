const std = @import("std");
const linux = std.os.linux;
const little_endian = @import("builtin").target.cpu.arch.endian() == .little;

// Loading of small BPF programs through bpf(2), enough to obtain a program
// file descriptor to attach as XDP program (`link.linkSetXdpFd`) or as tc
// classifier or action.
//
//     const fd = try bpf.loadSimpleBpf(.xdp, bpf.XDP_PASS);
//     defer _ = std.os.linux.close(fd);
//     try link.linkSetXdpFd(&sock, index, fd);

pub const BpfError = error{
    // Loading needs CAP_BPF (or CAP_SYS_ADMIN) plus, for network program
    // types, CAP_NET_ADMIN; unprivileged loading is usually disabled.
    PermissionDenied,
    // The kernel was built without BPF.
    Unsupported,
    // The verifier rejected the program, or the program type is unknown.
    InvalidProgram,
    // More instructions than the kernel accepts.
    ProgramTooLarge,
    OutOfMemory,
    TooManyOpenFiles,
    Unexpected,
};

// enum bpf_cmd
pub const BPF_PROG_LOAD: u32 = 5;

// enum bpf_prog_type
pub const ProgType = enum(u32) {
    unspec = 0,
    socket_filter = 1,
    kprobe = 2,
    sched_cls = 3,
    sched_act = 4,
    tracepoint = 5,
    xdp = 6,
    perf_event = 7,
    cgroup_skb = 8,
    cgroup_sock = 9,
    lwt_in = 10,
    lwt_out = 11,
    lwt_xmit = 12,
    sock_ops = 13,
    sk_skb = 14,
    cgroup_device = 15,
    sk_msg = 16,
    raw_tracepoint = 17,
    cgroup_sock_addr = 18,
    lwt_seg6local = 19,
    lirc_mode2 = 20,
    sk_reuseport = 21,
    flow_dissector = 22,
    cgroup_sysctl = 23,
    raw_tracepoint_writable = 24,
    cgroup_sockopt = 25,
    tracing = 26,
    struct_ops = 27,
    ext = 28,
    lsm = 29,
    sk_lookup = 30,
    syscall = 31,
    netfilter = 32,
    _,
};

// Return values of an XDP program (enum xdp_action).
pub const XDP_ABORTED: u32 = 0;
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;
pub const XDP_TX: u32 = 3;
pub const XDP_REDIRECT: u32 = 4;

// Instruction classes, operations and operand sources used below.
pub const BPF_JMP: u8 = 0x05;
pub const BPF_ALU64: u8 = 0x07;
pub const BPF_K: u8 = 0x00;
pub const BPF_MOV: u8 = 0xb0;
pub const BPF_EXIT: u8 = 0x90;

pub const BPF_OBJ_NAME_LEN = 16;

// struct bpf_insn
pub const Insn = extern struct {
    code: u8 = 0,
    // The bit fields dst_reg and src_reg, four bits each. The destination
    // register is in the low bits on little-endian machines and in the high
    // bits on big-endian ones.
    regs: u8 = 0,
    off: i16 = 0,
    imm: i32 = 0,

    // r<dst> = imm
    pub fn movImm(dst: u4, imm: i32) Insn {
        return .{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .regs = if (little_endian) dst else @as(u8, dst) << 4, .imm = imm };
    }

    // return r0
    pub fn exit() Insn {
        return .{ .code = BPF_JMP | BPF_EXIT };
    }
};

// The part of union bpf_attr that BPF_PROG_LOAD reads, up to prog_name.
// The pointers are 64 bits wide on every architecture.
pub const ProgLoadAttr = extern struct {
    prog_type: u32 = 0,
    insn_cnt: u32 = 0,
    insns: u64 align(8) = 0,
    license: u64 align(8) = 0,
    log_level: u32 = 0,
    log_size: u32 = 0,
    log_buf: u64 align(8) = 0,
    kern_version: u32 = 0,
    prog_flags: u32 = 0,
    prog_name: [BPF_OBJ_NAME_LEN]u8 = @splat(0),
};

// The two instructions of a program that returns `ret` for every packet or
// event: `r0 = ret; exit`.
pub fn simpleProgram(ret: u32) [2]Insn {
    return .{ Insn.movImm(0, @bitCast(ret)), Insn.exit() };
}

// Fill in the BPF_PROG_LOAD attributes for a program. `insns`, `license`
// and `log` must stay valid until the syscall has returned. A non-empty
// `log` receives the verifier's messages.
pub fn buildProgLoadAttr(prog_type: ProgType, insns: []const Insn, license: [*:0]const u8, log: []u8) ProgLoadAttr {
    return .{
        .prog_type = @backingInt(prog_type),
        .insn_cnt = @intCast(insns.len),
        .insns = @intFromPtr(insns.ptr),
        .license = @intFromPtr(license),
        .log_level = @intFromBool(log.len > 0),
        .log_size = @intCast(log.len),
        .log_buf = if (log.len > 0) @intFromPtr(log.ptr) else 0,
    };
}

// Load a program and return its file descriptor (close-on-exec). The caller
// closes it; a program stays loaded while a descriptor or an attachment
// refers to it. On error.InvalidProgram a non-empty `log` holds the
// verifier's NUL-terminated explanation.
pub fn progLoad(prog_type: ProgType, insns: []const Insn, license: [*:0]const u8, log: []u8) BpfError!linux.fd_t {
    if (insns.len == 0) return error.InvalidProgram;
    if (log.len > 0) log[0] = 0;
    var attr = buildProgLoadAttr(prog_type, insns, license, log);
    // The verifier may ask for the load to be repeated.
    var attempts: u8 = 0;
    while (true) {
        attempts += 1;
        const rc = linux.syscall3(.bpf, BPF_PROG_LOAD, @intFromPtr(&attr), @sizeOf(ProgLoadAttr));
        switch (linux.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            .AGAIN => if (attempts >= 5) return error.Unexpected,
            .PERM => return error.PermissionDenied,
            .NOSYS => return error.Unsupported,
            // EACCES is the verifier's usual verdict on an unsafe program.
            .INVAL, .ACCES, .FAULT, .NOSPC => return error.InvalidProgram,
            .@"2BIG" => return error.ProgramTooLarge,
            .NOMEM => return error.OutOfMemory,
            .MFILE, .NFILE => return error.TooManyOpenFiles,
            else => return error.Unexpected,
        }
    }
}

// loadSimpleBpf loads a trivial program of the given type that returns `ret`
// and returns its file descriptor, for trying out XDP and tc attachment.
pub fn loadSimpleBpf(prog_type: ProgType, ret: u32) BpfError!linux.fd_t {
    const insns = simpleProgram(ret);
    return progLoad(prog_type, &insns, "ASL2", &.{});
}
