// XFRM (IPsec) over NETLINK_XFRM: security associations ("states"),
// security policies and kernel notifications.
//
// Every operation takes a socket opened with
// `nl.NetlinkSocket.open(nl.NETLINK_XFRM)`. This file holds the wire
// constants and structures and the types shared by states and policies; the
// operations live in xfrm_state.zig, xfrm_policy.zig and xfrm_monitor.zig
// and are re-exported at the end of this file.
const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");

// XFRM_MSG_* message types.
pub const XFRM_MSG_BASE: u16 = 0x10;
pub const XFRM_MSG_NEWSA: u16 = 0x10;
pub const XFRM_MSG_DELSA: u16 = 0x11;
pub const XFRM_MSG_GETSA: u16 = 0x12;
pub const XFRM_MSG_NEWPOLICY: u16 = 0x13;
pub const XFRM_MSG_DELPOLICY: u16 = 0x14;
pub const XFRM_MSG_GETPOLICY: u16 = 0x15;
pub const XFRM_MSG_ALLOCSPI: u16 = 0x16;
pub const XFRM_MSG_ACQUIRE: u16 = 0x17;
pub const XFRM_MSG_EXPIRE: u16 = 0x18;
pub const XFRM_MSG_UPDPOLICY: u16 = 0x19;
pub const XFRM_MSG_UPDSA: u16 = 0x1a;
pub const XFRM_MSG_POLEXPIRE: u16 = 0x1b;
pub const XFRM_MSG_FLUSHSA: u16 = 0x1c;
pub const XFRM_MSG_FLUSHPOLICY: u16 = 0x1d;
pub const XFRM_MSG_NEWAE: u16 = 0x1e;
pub const XFRM_MSG_GETAE: u16 = 0x1f;
pub const XFRM_MSG_REPORT: u16 = 0x20;
pub const XFRM_MSG_MIGRATE: u16 = 0x21;
pub const XFRM_MSG_NEWSADINFO: u16 = 0x22;
pub const XFRM_MSG_GETSADINFO: u16 = 0x23;
pub const XFRM_MSG_NEWSPDINFO: u16 = 0x24;
pub const XFRM_MSG_GETSPDINFO: u16 = 0x25;
pub const XFRM_MSG_MAPPING: u16 = 0x26;
pub const XFRM_MSG_SETDEFAULT: u16 = 0x27;
pub const XFRM_MSG_GETDEFAULT: u16 = 0x28;

// XFRMA_* attribute types.
pub const XFRMA_UNSPEC: u16 = 0;
pub const XFRMA_ALG_AUTH: u16 = 1;
pub const XFRMA_ALG_CRYPT: u16 = 2;
pub const XFRMA_ALG_COMP: u16 = 3;
pub const XFRMA_ENCAP: u16 = 4;
pub const XFRMA_TMPL: u16 = 5;
pub const XFRMA_SA: u16 = 6;
pub const XFRMA_POLICY: u16 = 7;
pub const XFRMA_SEC_CTX: u16 = 8;
pub const XFRMA_LTIME_VAL: u16 = 9;
pub const XFRMA_REPLAY_VAL: u16 = 10;
pub const XFRMA_REPLAY_THRESH: u16 = 11;
pub const XFRMA_ETIMER_THRESH: u16 = 12;
pub const XFRMA_SRCADDR: u16 = 13;
pub const XFRMA_COADDR: u16 = 14;
pub const XFRMA_LASTUSED: u16 = 15;
pub const XFRMA_POLICY_TYPE: u16 = 16;
pub const XFRMA_MIGRATE: u16 = 17;
pub const XFRMA_ALG_AEAD: u16 = 18;
pub const XFRMA_KMADDRESS: u16 = 19;
pub const XFRMA_ALG_AUTH_TRUNC: u16 = 20;
pub const XFRMA_MARK: u16 = 21;
pub const XFRMA_TFCPAD: u16 = 22;
pub const XFRMA_REPLAY_ESN_VAL: u16 = 23;
pub const XFRMA_SA_EXTRA_FLAGS: u16 = 24;
pub const XFRMA_PROTO: u16 = 25;
pub const XFRMA_ADDRESS_FILTER: u16 = 26;
pub const XFRMA_PAD: u16 = 27;
pub const XFRMA_OFFLOAD_DEV: u16 = 28;
pub const XFRMA_SET_MARK: u16 = 29;
pub const XFRMA_OUTPUT_MARK: u16 = XFRMA_SET_MARK;
pub const XFRMA_SET_MARK_MASK: u16 = 30;
pub const XFRMA_IF_ID: u16 = 31;
pub const XFRMA_MTIMER_THRESH: u16 = 32;
pub const XFRMA_SA_DIR: u16 = 33;
pub const XFRMA_NAT_KEEPALIVE_INTERVAL: u16 = 34;
pub const XFRMA_SA_PCPU: u16 = 35;

// Multicast groups (enum xfrm_nlgroups), for `NetlinkSocket.subscribe`.
pub const XFRMNLGRP_NONE: u32 = 0;
pub const XFRMNLGRP_ACQUIRE: u32 = 1;
pub const XFRMNLGRP_EXPIRE: u32 = 2;
pub const XFRMNLGRP_SA: u32 = 3;
pub const XFRMNLGRP_POLICY: u32 = 4;
pub const XFRMNLGRP_AEVENTS: u32 = 5;
pub const XFRMNLGRP_REPORT: u32 = 6;
pub const XFRMNLGRP_MIGRATE: u32 = 7;
pub const XFRMNLGRP_MAPPING: u32 = 8;

// "No limit" for the byte and packet counts of a lifetime configuration.
pub const XFRM_INF: u64 = std.math.maxInt(u64);

// xfrm_usersa_info flags.
pub const XFRM_STATE_NOECN: u8 = 1;
pub const XFRM_STATE_DECAP_DSCP: u8 = 2;
pub const XFRM_STATE_NOPMTUDISC: u8 = 4;
pub const XFRM_STATE_WILDRECV: u8 = 8;
pub const XFRM_STATE_ICMP: u8 = 16;
pub const XFRM_STATE_AF_UNSPEC: u8 = 32;
pub const XFRM_STATE_ALIGN4: u8 = 64;
pub const XFRM_STATE_ESN: u8 = 128;

// XFRMA_SA_EXTRA_FLAGS bits.
pub const XFRM_SA_XFLAG_DONT_ENCAP_DSCP: u32 = 1;
pub const XFRM_SA_XFLAG_OSEQ_MAY_WRAP: u32 = 2;

// xfrm_userpolicy_info flags.
pub const XFRM_POLICY_LOCALOK: u8 = 1;
pub const XFRM_POLICY_ICMP: u8 = 2;
pub const XFRM_POLICY_CPU_ACQUIRE: u8 = 4;

// xfrm_user_offload flags.
pub const XFRM_OFFLOAD_IPV6: u8 = 1;
pub const XFRM_OFFLOAD_INBOUND: u8 = 2;
pub const XFRM_OFFLOAD_PACKET: u8 = 4;

// The kernel accepts at most this many templates per policy.
pub const XFRM_MAX_DEPTH: usize = 6;

// xfrm_address_t: an IPv4 address in the first four bytes or an IPv6
// address, in network byte order.
pub const XfrmAddress = [16]u8;

// struct xfrm_id. `spi` is big-endian on the wire.
pub const XfrmId = extern struct {
    daddr: XfrmAddress = @splat(0),
    spi: u32 = 0,
    proto: u8 = 0,
    pad: [3]u8 = @splat(0),
};

// struct xfrm_selector. The ports and their masks are big-endian on the wire.
pub const XfrmSelector = extern struct {
    daddr: XfrmAddress = @splat(0),
    saddr: XfrmAddress = @splat(0),
    dport: u16 = 0,
    dport_mask: u16 = 0,
    sport: u16 = 0,
    sport_mask: u16 = 0,
    family: u16 = 0,
    prefixlen_d: u8 = 0,
    prefixlen_s: u8 = 0,
    proto: u8 = 0,
    pad: [3]u8 = @splat(0),
    ifindex: i32 = 0,
    user: u32 = 0,
};

// struct xfrm_lifetime_cfg.
pub const XfrmLifetimeCfg = extern struct {
    soft_byte_limit: u64 = 0,
    hard_byte_limit: u64 = 0,
    soft_packet_limit: u64 = 0,
    hard_packet_limit: u64 = 0,
    soft_add_expires_seconds: u64 = 0,
    hard_add_expires_seconds: u64 = 0,
    soft_use_expires_seconds: u64 = 0,
    hard_use_expires_seconds: u64 = 0,
};

// struct xfrm_lifetime_cur.
pub const XfrmLifetimeCur = extern struct {
    bytes: u64 = 0,
    packets: u64 = 0,
    add_time: u64 = 0,
    use_time: u64 = 0,
};

// struct xfrm_stats.
pub const XfrmStats = extern struct {
    replay_window: u32 = 0,
    replay: u32 = 0,
    integrity_failed: u32 = 0,
};

// struct xfrm_mark.
pub const XfrmMark = extern struct {
    v: u32 = 0,
    m: u32 = 0,
};

// The padding that ends a structure holding `used` bytes and a u64, whose
// alignment is 8 on most targets but 4 on x86. It is an explicit field where
// it exists so that no uninitialised byte is sent.
fn tailPad(comptime used: usize) usize {
    return std.mem.alignForward(usize, used, @alignOf(XfrmLifetimeCfg)) - used;
}

// struct xfrm_usersa_info: fixed header of XFRM_MSG_NEWSA / XFRM_MSG_UPDSA.
pub const XfrmUsersaInfo = extern struct {
    sel: XfrmSelector = .{},
    id: XfrmId = .{},
    saddr: XfrmAddress = @splat(0),
    lft: XfrmLifetimeCfg = .{},
    curlft: XfrmLifetimeCur = .{},
    stats: XfrmStats = .{},
    seq: u32 = 0,
    reqid: u32 = 0,
    family: u16 = 0,
    mode: u8 = 0,
    replay_window: u8 = 0,
    flags: u8 = 0,
    pad: [tailPad(217)]u8 = @splat(0),
};

// struct xfrm_usersa_id: fixed header of XFRM_MSG_GETSA / XFRM_MSG_DELSA.
// `spi` is big-endian on the wire.
pub const XfrmUsersaId = extern struct {
    daddr: XfrmAddress = @splat(0),
    spi: u32 = 0,
    family: u16 = 0,
    proto: u8 = 0,
    pad: u8 = 0,
};

// struct xfrm_userspi_info: fixed header of XFRM_MSG_ALLOCSPI.
pub const XfrmUserSpiInfo = extern struct {
    info: XfrmUsersaInfo = .{},
    min: u32 = 0,
    max: u32 = 0,
};

// struct xfrm_usersa_flush: fixed header of XFRM_MSG_FLUSHSA.
pub const XfrmUsersaFlush = extern struct {
    proto: u8 = 0,
};

// struct xfrm_algo without its trailing key (XFRMA_ALG_AUTH,
// XFRMA_ALG_CRYPT, XFRMA_ALG_COMP). The key length is in bits.
pub const XfrmAlgoHdr = extern struct {
    alg_name: [64]u8 = @splat(0),
    alg_key_len: u32 = 0,
};

// struct xfrm_algo_auth without its trailing key (XFRMA_ALG_AUTH_TRUNC).
pub const XfrmAlgoAuthHdr = extern struct {
    alg_name: [64]u8 = @splat(0),
    alg_key_len: u32 = 0,
    alg_trunc_len: u32 = 0,
};

// struct xfrm_algo_aead without its trailing key (XFRMA_ALG_AEAD).
pub const XfrmAlgoAeadHdr = extern struct {
    alg_name: [64]u8 = @splat(0),
    alg_key_len: u32 = 0,
    alg_icv_len: u32 = 0,
};

// struct xfrm_encap_tmpl (XFRMA_ENCAP). The ports are big-endian on the wire.
pub const XfrmEncapTmpl = extern struct {
    encap_type: u16 = 0,
    encap_sport: u16 = 0,
    encap_dport: u16 = 0,
    pad: [2]u8 = @splat(0),
    encap_oa: XfrmAddress = @splat(0),
};

// struct xfrm_replay_state (XFRMA_REPLAY_VAL).
pub const XfrmReplayState = extern struct {
    oseq: u32 = 0,
    seq: u32 = 0,
    bitmap: u32 = 0,
};

// struct xfrm_replay_state_esn without its trailing bitmap
// (XFRMA_REPLAY_ESN_VAL). `bmp_len` counts 32-bit bitmap words.
pub const XfrmReplayStateEsn = extern struct {
    bmp_len: u32 = 0,
    oseq: u32 = 0,
    seq: u32 = 0,
    oseq_hi: u32 = 0,
    seq_hi: u32 = 0,
    replay_window: u32 = 0,
};

// struct xfrm_user_offload (XFRMA_OFFLOAD_DEV).
pub const XfrmUserOffload = extern struct {
    ifindex: i32 = 0,
    flags: u8 = 0,
    pad: [3]u8 = @splat(0),
};

// struct xfrm_userpolicy_info: fixed header of XFRM_MSG_NEWPOLICY /
// XFRM_MSG_UPDPOLICY.
pub const XfrmUserpolicyInfo = extern struct {
    sel: XfrmSelector = .{},
    lft: XfrmLifetimeCfg = .{},
    curlft: XfrmLifetimeCur = .{},
    priority: u32 = 0,
    index: u32 = 0,
    dir: u8 = 0,
    action: u8 = 0,
    flags: u8 = 0,
    share: u8 = 0,
    pad: [tailPad(164)]u8 = @splat(0),
};

// struct xfrm_userpolicy_id: fixed header of XFRM_MSG_GETPOLICY /
// XFRM_MSG_DELPOLICY.
pub const XfrmUserpolicyId = extern struct {
    sel: XfrmSelector = .{},
    index: u32 = 0,
    dir: u8 = 0,
    pad: [3]u8 = @splat(0),
};

// struct xfrm_user_tmpl: one entry of XFRMA_TMPL.
pub const XfrmUserTmpl = extern struct {
    id: XfrmId = .{},
    family: u16 = 0,
    pad1: [2]u8 = @splat(0),
    saddr: XfrmAddress = @splat(0),
    reqid: u32 = 0,
    mode: u8 = 0,
    share: u8 = 0,
    optional: u8 = 0,
    pad2: u8 = 0,
    aalgos: u32 = 0,
    ealgos: u32 = 0,
    calgos: u32 = 0,
};

// struct xfrm_userpolicy_default: payload of XFRM_MSG_SETDEFAULT /
// XFRM_MSG_GETDEFAULT.
pub const XfrmUserpolicyDefault = extern struct {
    in: u8 = 0,
    fwd: u8 = 0,
    out: u8 = 0,
};

// struct xfrm_user_expire: fixed header of XFRM_MSG_EXPIRE.
pub const XfrmUserExpire = extern struct {
    state: XfrmUsersaInfo = .{},
    hard: u8 = 0,
    pad: [tailPad(@sizeOf(XfrmUsersaInfo) + 1)]u8 = @splat(0),
};

// struct xfrm_user_polexpire: fixed header of XFRM_MSG_POLEXPIRE.
pub const XfrmUserPolexpire = extern struct {
    pol: XfrmUserpolicyInfo = .{},
    hard: u8 = 0,
    pad: [tailPad(@sizeOf(XfrmUserpolicyInfo) + 1)]u8 = @splat(0),
};

// struct xfrm_user_acquire: fixed header of XFRM_MSG_ACQUIRE.
pub const XfrmUserAcquire = extern struct {
    id: XfrmId = .{},
    saddr: XfrmAddress = @splat(0),
    sel: XfrmSelector = .{},
    policy: XfrmUserpolicyInfo = .{},
    aalgos: u32 = 0,
    ealgos: u32 = 0,
    calgos: u32 = 0,
    seq: u32 = 0,
};

pub const XfrmError = error{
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
    Unexpected,
    // The request does not fit the request buffer.
    RequestTooLarge,
    // The kernel has no such state or policy (ESRCH or ENOENT).
    NotFound,
    // The kernel already has that state or policy (EEXIST).
    AlreadyExists,
    // The kernel lacks the protocol, mode or algorithm asked for, usually
    // because a module is not loaded (ENOSYS, EPROTONOSUPPORT, EAFNOSUPPORT,
    // EOPNOTSUPP, and ENOENT when adding or updating a state).
    Unsupported,
} || BuildError;

// Reasons a value cannot be expressed as a request.
pub const BuildError = error{
    // Addresses of one object are not all of the same address family, or
    // contradict its explicit family.
    FamilyMismatch,
    // A state needs a non-zero SPI to be added or updated: the kernel would
    // accept it, but it could never be deleted again.
    MissingSpi,
    // ESN needs a replay window, except on a state with sa_dir .out.
    EsnWithoutReplayWindow,
};

// IPsec transformation protocol; the values are IP protocol numbers.
pub const Proto = enum(u8) {
    // In a flush: every protocol. In a template: unset.
    any = 0,
    route2 = 43,
    esp = 50,
    ah = 51,
    hao = 60,
    comp = 108,
    ipsec_any = 255,
    _,

    pub fn toString(self: Proto) []const u8 {
        return switch (self) {
            .any => "any",
            .route2 => "route2",
            .esp => "esp",
            .ah => "ah",
            .hao => "hao",
            .comp => "comp",
            .ipsec_any => "ipsec-any",
            _ => "unknown",
        };
    }
};

// IPsec encapsulation mode (XFRM_MODE_*).
pub const Mode = enum(u8) {
    transport = 0,
    tunnel = 1,
    route_optimization = 2,
    in_trigger = 3,
    beet = 4,
    iptfs = 5,
    _,

    pub fn toString(self: Mode) []const u8 {
        return switch (self) {
            .transport => "transport",
            .tunnel => "tunnel",
            .route_optimization => "ro",
            .in_trigger => "in_trigger",
            .beet => "beet",
            .iptfs => "iptfs",
            _ => "unknown",
        };
    }
};

// Direction a state is bound to (XFRM_SA_DIR_*, Linux 6.10).
pub const SaDir = enum(u8) {
    unspec = 0,
    in = 1,
    out = 2,
    _,
};

// The mark a state or policy is bound to. A mask of 0 is sent as an
// all-ones mask; the kernel reports the mask it stores.
pub const Mark = struct {
    value: u32 = 0,
    mask: u32 = 0,

    // Whether two marks select the same packets, an unset mask being all
    // ones.
    pub fn eql(self: Mark, other: Mark) bool {
        return self.value == other.value and self.wireMask() == other.wireMask();
    }

    fn wireMask(self: Mark) u32 {
        return if (self.mask == 0) std.math.maxInt(u32) else self.mask;
    }
};

// Traffic selector of a policy or a state.
pub const Selector = struct {
    // Address family; derived from dst, then src, when 0. When neither is set
    // it is IPv4 in a policy and the family of the state in a state.
    family: u8 = 0,
    // null matches every address. A selector reported by the kernel always
    // carries both networks; "every address" is then a prefix length of 0.
    dst: ?types.IPNet = null,
    src: ?types.IPNet = null,
    // Upper-layer IP protocol number (6 for TCP, 17 for UDP); 0 matches all.
    proto: u8 = 0,
    // 0 matches every port, anything else exactly that port.
    dst_port: u16 = 0,
    src_port: u16 = 0,
    ifindex: i32 = 0,

    // Whether two selectors match the same traffic. An unset network equals
    // the all-zero network of prefix length 0.
    pub fn eql(self: *const Selector, other: *const Selector) bool {
        const a = selectorToWire(self) catch return false;
        const b = selectorToWire(other) catch return false;
        return std.mem.eql(u8, std.mem.asBytes(&a), std.mem.asBytes(&b));
    }
};

// The wire form of an address: IPv4 in the first four bytes, the rest zero.
// A v4-mapped IPv6 address is sent as the IPv4 address it stands for.
pub fn addressToWire(addr: ?nl.Address) XfrmAddress {
    var raw: XfrmAddress = @splat(0);
    const a = (addr orelse return raw).unmapV4();
    const bytes = a.toBytes();
    @memcpy(raw[0..bytes.len], bytes);
    return raw;
}

// The address of the given family held in `raw`, or null for a family that
// is neither IPv4 nor IPv6.
pub fn addressFromWire(raw: XfrmAddress, family: u16) ?nl.Address {
    return switch (family) {
        nl.FAMILY_V4 => .{ .v4 = raw[0..4].* },
        nl.FAMILY_V6 => .{ .v6 = raw },
        else => null,
    };
}

// The address family shared by the given addresses. `explicit` is a family
// stated by the caller (0: none) and `fallback` the answer when nothing
// determines one.
pub fn commonFamily(explicit: u8, addrs: []const ?nl.Address, fallback: u8) BuildError!u8 {
    var family: u8 = explicit;
    for (addrs) |maybe| {
        const addr = maybe orelse continue;
        const f = nl.getIPFamily(addr.unmapV4());
        if (family != 0 and family != f) return error.FamilyMismatch;
        family = f;
    }
    return if (family != 0) family else fallback;
}

// The prefix length of a network whose address is sent by `addressToWire`.
// 96 to 128 on a v4-mapped address counts from the start of the IPv6 form.
fn prefixToWire(net: types.IPNet) u8 {
    if (net.ip.isV4Mapped() and net.prefix_len >= 96) return net.prefix_len - 96;
    return net.prefix_len;
}

pub fn selectorToWire(sel: *const Selector) BuildError!XfrmSelector {
    var raw = XfrmSelector{};
    raw.family = try commonFamily(
        sel.family,
        &.{ if (sel.dst) |n| n.ip else null, if (sel.src) |n| n.ip else null },
        nl.FAMILY_V4,
    );
    if (sel.dst) |dst| {
        raw.daddr = addressToWire(dst.ip);
        raw.prefixlen_d = prefixToWire(dst);
    }
    if (sel.src) |src| {
        raw.saddr = addressToWire(src.ip);
        raw.prefixlen_s = prefixToWire(src);
    }
    raw.proto = sel.proto;
    raw.dport = std.mem.nativeToBig(u16, sel.dst_port);
    raw.sport = std.mem.nativeToBig(u16, sel.src_port);
    if (sel.dst_port != 0) raw.dport_mask = 0xffff;
    if (sel.src_port != 0) raw.sport_mask = 0xffff;
    raw.ifindex = sel.ifindex;
    return raw;
}

pub fn selectorFromWire(raw: *const XfrmSelector) Selector {
    var sel = Selector{
        .family = std.math.cast(u8, raw.family) orelse 0,
        .proto = raw.proto,
        .dst_port = std.mem.bigToNative(u16, raw.dport),
        .src_port = std.mem.bigToNative(u16, raw.sport),
        .ifindex = raw.ifindex,
    };
    if (addressFromWire(raw.daddr, raw.family)) |ip| sel.dst = .{ .ip = ip, .prefix_len = raw.prefixlen_d };
    if (addressFromWire(raw.saddr, raw.family)) |ip| sel.src = .{ .ip = ip, .prefix_len = raw.prefixlen_s };
    return sel;
}

pub fn markToWire(mark: Mark) XfrmMark {
    return .{ .v = mark.value, .m = if (mark.mask == 0) std.math.maxInt(u32) else mark.mask };
}

// Append one attribute to a request.
pub fn addAttr(req: *nl.NetlinkRequest, attr_type: u16, data: ?[]const u8) void {
    var attr = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer attr.deinit();
    req.addRtAttr(&attr);
}

// Translate a failed request into an XfrmError. The errno of a kernel
// rejection stays available in `sock.last_errno`.
pub fn mapError(sock: *const nl.NetlinkSocket, err: anyerror) XfrmError {
    const E = std.os.linux.E;
    return switch (err) {
        // Only a kernel rejection sets last_errno, so it is fresh here.
        error.NetlinkError => switch (sock.last_errno) {
            @backingInt(E.SRCH), @backingInt(E.NOENT) => error.NotFound,
            @backingInt(E.EXIST) => error.AlreadyExists,
            @backingInt(E.NOSYS),
            @backingInt(E.PROTONOSUPPORT),
            @backingInt(E.AFNOSUPPORT),
            @backingInt(E.OPNOTSUPP),
            => error.Unsupported,
            else => error.NetlinkError,
        },
        error.RequestTooLarge => error.RequestTooLarge,
        error.OutOfMemory => error.OutOfMemory,
        error.SendFailed => error.SendFailed,
        error.RecvFailed => error.RecvFailed,
        error.ShortRead => error.ShortRead,
        error.WrongSenderPid => error.WrongSenderPid,
        error.InvalidMessage => error.InvalidMessage,
        error.DumpInterrupted => error.DumpInterrupted,
        else => error.Unexpected,
    };
}

// Send a request whose replies carry nothing of interest.
pub fn execute(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) XfrmError!void {
    const allocator = std.heap.page_allocator;
    const result = req.executeAlloc(sock, allocator) catch |err| return mapError(sock, err);
    for (result) |item| allocator.free(item);
    allocator.free(result);
}

// Send a request and decode its first reply with `parse`.
pub fn executeOne(
    sock: *nl.NetlinkSocket,
    req: *nl.NetlinkRequest,
    comptime T: type,
    comptime parse: fn ([]const u8) ?T,
) XfrmError!T {
    const allocator = std.heap.page_allocator;
    const result = req.executeAlloc(sock, allocator) catch |err| return mapError(sock, err);
    defer {
        for (result) |item| allocator.free(item);
        allocator.free(result);
    }
    if (result.len == 0) return error.InvalidMessage;
    return parse(result[0]) orelse error.InvalidMessage;
}

const state = @import("xfrm_state.zig");
const policy = @import("xfrm_policy.zig");
const monitor = @import("xfrm_monitor.zig");

pub const max_algo_name_len = state.max_algo_name_len;
pub const max_algo_key_len = state.max_algo_key_len;
pub const Algo = state.Algo;
pub const EncapType = state.EncapType;
pub const Encap = state.Encap;
pub const Limits = state.Limits;
pub const Stats = state.Stats;
pub const ReplayState = state.ReplayState;
pub const Offload = state.Offload;
pub const XfrmState = state.XfrmState;
pub const default_spi_min = state.default_spi_min;
pub const default_spi_max = state.default_spi_max;
pub const xfrmStateAdd = state.xfrmStateAdd;
pub const xfrmStateUpdate = state.xfrmStateUpdate;
pub const xfrmStateDel = state.xfrmStateDel;
pub const xfrmStateGet = state.xfrmStateGet;
pub const xfrmStateList = state.xfrmStateList;
pub const xfrmStateFlush = state.xfrmStateFlush;
pub const xfrmStateAllocSpi = state.xfrmStateAllocSpi;
pub const xfrmStateAllocSpiRange = state.xfrmStateAllocSpiRange;
pub const buildStateRequest = state.buildStateRequest;
pub const buildStateIdRequest = state.buildStateIdRequest;
pub const buildAllocSpiRequest = state.buildAllocSpiRequest;
pub const buildStateFlushRequest = state.buildStateFlushRequest;
pub const parseStateMsg = state.parseStateMsg;
pub const parseStateParts = state.parseStateParts;

pub const max_policy_tmpls = policy.max_policy_tmpls;
pub const Dir = policy.Dir;
pub const PolicyAction = policy.PolicyAction;
pub const XfrmPolicyTmpl = policy.XfrmPolicyTmpl;
pub const XfrmPolicy = policy.XfrmPolicy;
pub const DefaultAction = policy.DefaultAction;
pub const DefaultPolicy = policy.DefaultPolicy;
pub const xfrmPolicyAdd = policy.xfrmPolicyAdd;
pub const xfrmPolicyUpdate = policy.xfrmPolicyUpdate;
pub const xfrmPolicyDel = policy.xfrmPolicyDel;
pub const xfrmPolicyGet = policy.xfrmPolicyGet;
pub const xfrmPolicyList = policy.xfrmPolicyList;
pub const xfrmPolicyFlush = policy.xfrmPolicyFlush;
pub const xfrmPolicyGetDefault = policy.xfrmPolicyGetDefault;
pub const xfrmPolicySetDefault = policy.xfrmPolicySetDefault;
pub const buildPolicyRequest = policy.buildPolicyRequest;
pub const buildPolicyIdRequest = policy.buildPolicyIdRequest;
pub const buildDefaultPolicyRequest = policy.buildDefaultPolicyRequest;
pub const parsePolicyMsg = policy.parsePolicyMsg;
pub const parsePolicyParts = policy.parsePolicyParts;
pub const parseDefaultPolicyMsg = policy.parseDefaultPolicyMsg;

pub const XfrmGroups = monitor.XfrmGroups;
pub const XfrmEvent = monitor.XfrmEvent;
pub const XfrmExpire = monitor.XfrmExpire;
pub const XfrmAcquire = monitor.XfrmAcquire;
pub const XfrmPolicyExpire = monitor.XfrmPolicyExpire;
pub const XfrmMonitor = monitor.XfrmMonitor;
pub const MonitorOpenError = monitor.MonitorOpenError;
pub const MonitorError = monitor.MonitorError;
pub const parseXfrmEvent = monitor.parseXfrmEvent;
