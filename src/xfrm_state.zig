// XFRM states (IPsec security associations): `ip xfrm state`.
const std = @import("std");
const nl = @import("nl.zig");
const xfrm = @import("xfrm.zig");

const XfrmError = xfrm.XfrmError;
const BuildError = xfrm.BuildError;

// Longest algorithm name, without the trailing NUL the kernel requires.
pub const max_algo_name_len = 63;
// Longest key an Algo carries inline, in bytes.
pub const max_algo_key_len = 256;

// An algorithm and its key (`ip xfrm state ... auth|enc|aead|comp`).
pub const Algo = struct {
    name: [max_algo_name_len]u8 = @splat(0),
    name_len: u8 = 0,
    key: [max_algo_key_len]u8 = @splat(0),
    key_len: u16 = 0,
    // Authentication only: length of the truncated ICV in bits. 0 lets the
    // kernel use the algorithm's default.
    truncate_len: u32 = 0,
    // AEAD only: length of the ICV in bits.
    icv_len: u32 = 0,

    pub fn init(name: []const u8, key: []const u8) error{ NameTooLong, KeyTooLong }!Algo {
        if (name.len > max_algo_name_len) return error.NameTooLong;
        if (key.len > max_algo_key_len) return error.KeyTooLong;
        var algo = Algo{ .name_len = @intCast(name.len), .key_len = @intCast(key.len) };
        @memcpy(algo.name[0..name.len], name);
        @memcpy(algo.key[0..key.len], key);
        return algo;
    }

    pub fn getName(self: *const Algo) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn getKey(self: *const Algo) []const u8 {
        return self.key[0..self.key_len];
    }

    // Whether two algorithms have the same name and key. The ICV lengths
    // are compared only where both sides state one, because the kernel
    // fills in the default of an unset length.
    pub fn eql(self: *const Algo, other: *const Algo) bool {
        return std.mem.eql(u8, self.getName(), other.getName()) and
            std.mem.eql(u8, self.getKey(), other.getKey()) and
            (self.truncate_len == 0 or other.truncate_len == 0 or self.truncate_len == other.truncate_len) and
            (self.icv_len == 0 or other.icv_len == 0 or self.icv_len == other.icv_len);
    }
};

// Encapsulation of the IPsec packets (xfrm_encap_tmpl.encap_type).
pub const EncapType = enum(u16) {
    espinudp_non_ike = 1,
    espinudp = 2,
    espintcp = 7,
    _,

    pub fn toString(self: EncapType) []const u8 {
        return switch (self) {
            .espinudp_non_ike => "espinudp-non-ike",
            .espinudp => "espinudp",
            .espintcp => "espintcp",
            _ => "unknown",
        };
    }
};

// NAT traversal encapsulation of a state.
pub const Encap = struct {
    type_: EncapType = .espinudp,
    src_port: u16 = 0,
    dst_port: u16 = 0,
    // Reported in the address family of the state.
    original_address: ?nl.Address = null,
};

// Lifetime limits of a state. When adding or updating, a byte or packet
// limit of 0 means "no limit" and is sent as XFRM_INF; the kernel reports
// such a limit as XFRM_INF. A time limit of 0 never expires.
pub const Limits = struct {
    byte_soft: u64 = 0,
    byte_hard: u64 = 0,
    packet_soft: u64 = 0,
    packet_hard: u64 = 0,
    time_soft: u64 = 0,
    time_hard: u64 = 0,
    time_use_soft: u64 = 0,
    time_use_hard: u64 = 0,
};

// What a state has processed so far, the time it was installed and first
// used (seconds since the epoch, 0: never) and its replay counters. Only
// reported by the kernel.
pub const Stats = struct {
    replay_window: u32 = 0,
    replay: u32 = 0,
    failed: u32 = 0,
    bytes: u64 = 0,
    packets: u64 = 0,
    add_time: u64 = 0,
    use_time: u64 = 0,
};

// Sequence numbers of the legacy (non-ESN) anti-replay mode.
pub const ReplayState = struct {
    oseq: u32 = 0,
    seq: u32 = 0,
    bitmap: u32 = 0,
};

// Hardware offload of a state: the device and XFRM_OFFLOAD_* flags.
pub const Offload = struct {
    ifindex: i32 = 0,
    flags: u8 = 0,
};

// An IPsec security association.
pub const XfrmState = struct {
    // Address family; derived from dst, then src, when 0, and IPv4 when
    // neither is set. Always set on a state reported by the kernel.
    family: u8 = 0,
    // A state reported by the kernel always carries both addresses.
    dst: ?nl.Address = null,
    src: ?nl.Address = null,
    proto: xfrm.Proto = .any,
    mode: xfrm.Mode = .transport,
    spi: u32 = 0,
    reqid: u32 = 0,
    // Size of the anti-replay window in packets. With `esn` it may exceed
    // the 32 packets of the legacy mode.
    replay_window: u32 = 0,
    limits: Limits = .{},
    statistics: Stats = .{},
    mark: ?xfrm.Mark = null,
    // Mark set on the packets the state produces. A mask of 0 means all
    // ones, and the kernel's all-ones mask is reported as 0.
    output_mark: ?xfrm.Mark = null,
    sa_dir: xfrm.SaDir = .unspec,
    // Id of the xfrm interface the state belongs to; 0: none.
    ifid: u32 = 0,
    // CPU the state is bound to (per-CPU states, Linux 6.13).
    pcpu_num: ?u32 = null,
    auth: ?Algo = null,
    crypt: ?Algo = null,
    aead: ?Algo = null,
    comp: ?Algo = null,
    encap: ?Encap = null,
    // Extended (64-bit) sequence numbers. Needs a replay window, except with
    // sa_dir .out, where the kernel only takes a window of 0.
    esn: bool = false,
    dont_encap_dscp: bool = false,
    oseq_may_wrap: bool = false,
    // XFRM_STATE_* flags other than XFRM_STATE_ESN, which `esn` controls.
    flags: u8 = 0,
    replay: ?ReplayState = null,
    offload: ?Offload = null,
    // Traffic the state applies to. A state reported by the kernel always
    // carries one.
    selector: ?xfrm.Selector = null,
};

// First and last SPI `xfrmStateAllocSpi` lets the kernel choose from; 1-255
// are reserved by IANA.
pub const default_spi_min: u32 = 0x100;
pub const default_spi_max: u32 = 0xffffffff;

// xfrmStateAdd adds a state. Its SPI must be set.
// Equivalent to: `ip xfrm state add $state`
pub fn xfrmStateAdd(sock: *nl.NetlinkSocket, state: *const XfrmState) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_NEWSA, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildStateRequest(&req, state);
    return installState(sock, &req);
}

// xfrmStateUpdate replaces an existing state, for example to change its
// limits.
// Equivalent to: `ip xfrm state update $state`
pub fn xfrmStateUpdate(sock: *nl.NetlinkSocket, state: *const XfrmState) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_UPDSA, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildStateRequest(&req, state);
    return installState(sock, &req);
}

fn installState(sock: *nl.NetlinkSocket, req: *nl.NetlinkRequest) XfrmError!void {
    xfrm.execute(sock, req) catch |err| {
        // ESRCH is "no state to update"; ENOENT is an algorithm the kernel
        // knows by name but cannot instantiate.
        if (err == error.NotFound and sock.last_errno == @backingInt(std.os.linux.E.NOENT)) return error.Unsupported;
        return err;
    };
}

// xfrmStateDel deletes the state identified by dst, proto, SPI and, when
// set, mark. Everything else is ignored.
// Equivalent to: `ip xfrm state del $state`
pub fn xfrmStateDel(sock: *nl.NetlinkSocket, state: *const XfrmState) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_DELSA, nl.NLM_F_ACK);
    try buildStateIdRequest(&req, state);
    return xfrm.execute(sock, &req);
}

// xfrmStateGet gets the state identified by dst, proto, SPI and, when set,
// mark. Returns error.NotFound when there is none.
// Equivalent to: `ip xfrm state get ID [ mark MARK [ mask MASK ] ]`
pub fn xfrmStateGet(sock: *nl.NetlinkSocket, state: *const XfrmState) XfrmError!XfrmState {
    // No NLM_F_ACK: the reply is the state itself, or an error.
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETSA, 0);
    try buildStateIdRequest(&req, state);
    return xfrm.executeOne(sock, &req, XfrmState, parseStateMsg);
}

// xfrmStateList gets the states of one address family (nl.FAMILY_ALL: all
// of them). The caller frees the slice.
// Equivalent to: `ip [-4|-6] xfrm state show`
pub fn xfrmStateList(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) XfrmError![]XfrmState {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_GETSA, nl.NLM_F_DUMP);

    const msgs = req.executeAlloc(sock, allocator) catch |err| return xfrm.mapError(sock, err);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var states: std.ArrayList(XfrmState) = .empty;
    errdefer states.deinit(allocator);

    for (msgs) |data| {
        const state = parseStateMsg(data) orelse continue;
        if (family != nl.FAMILY_ALL and state.family != family) continue;
        try states.append(allocator, state);
    }
    return try states.toOwnedSlice(allocator);
}

// xfrmStateFlush deletes every state of a protocol (.any: every state).
// Flushing when there is nothing to flush succeeds.
// Equivalent to: `ip xfrm state flush [ proto XFRM-PROTO ]`
pub fn xfrmStateFlush(sock: *nl.NetlinkSocket, proto: xfrm.Proto) XfrmError!void {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_FLUSHSA, nl.NLM_F_ACK);
    buildStateFlushRequest(&req, proto);
    return xfrm.execute(sock, &req);
}

// xfrmStateAllocSpi makes the kernel reserve an SPI for the state described
// by src, dst, proto, mode, reqid and, when set, mark, ifid, sa_dir and
// pcpu_num, and returns
// the resulting state, which has no algorithms yet. Complete it with
// `xfrmStateUpdate`.
// Equivalent to: `ip xfrm state allocspi`
pub fn xfrmStateAllocSpi(sock: *nl.NetlinkSocket, state: *const XfrmState) XfrmError!XfrmState {
    return xfrmStateAllocSpiRange(sock, state, default_spi_min, default_spi_max);
}

// Like `xfrmStateAllocSpi`, choosing the SPI from `min` to `max` inclusive.
// Equivalent to: `ip xfrm state allocspi ... min $min max $max`
pub fn xfrmStateAllocSpiRange(sock: *nl.NetlinkSocket, state: *const XfrmState, min: u32, max: u32) XfrmError!XfrmState {
    var req = nl.NetlinkRequest.init(xfrm.XFRM_MSG_ALLOCSPI, 0);
    try buildAllocSpiRequest(&req, state, min, max);
    return xfrm.executeOne(sock, &req, XfrmState, parseStateMsg);
}

fn usersaInfo(state: *const XfrmState) BuildError!xfrm.XfrmUsersaInfo {
    var msg = xfrm.XfrmUsersaInfo{};
    msg.family = try xfrm.commonFamily(state.family, &.{ state.dst, state.src }, nl.FAMILY_V4);
    msg.id.daddr = xfrm.addressToWire(state.dst);
    msg.id.proto = @backingInt(state.proto);
    msg.id.spi = std.mem.nativeToBig(u32, state.spi);
    msg.saddr = xfrm.addressToWire(state.src);
    msg.mode = @backingInt(state.mode);
    msg.reqid = state.reqid;
    // The header field is one byte; the legacy window is at most 32 packets
    // anyway.
    msg.replay_window = @intCast(@min(state.replay_window, std.math.maxInt(u8)));
    msg.flags = state.flags & ~xfrm.XFRM_STATE_ESN;
    if (state.selector) |*sel| {
        msg.sel = try xfrm.selectorToWire(sel);
        // The kernel completes an unspecified family with that of the state,
        // or leaves it open under XFRM_STATE_AF_UNSPEC.
        if (sel.family == 0 and sel.dst == null and sel.src == null) msg.sel.family = 0;
    }
    return msg;
}

fn limitsToLft(limits: Limits) xfrm.XfrmLifetimeCfg {
    return .{
        .soft_byte_limit = if (limits.byte_soft != 0) limits.byte_soft else xfrm.XFRM_INF,
        .hard_byte_limit = if (limits.byte_hard != 0) limits.byte_hard else xfrm.XFRM_INF,
        .soft_packet_limit = if (limits.packet_soft != 0) limits.packet_soft else xfrm.XFRM_INF,
        .hard_packet_limit = if (limits.packet_hard != 0) limits.packet_hard else xfrm.XFRM_INF,
        .soft_add_expires_seconds = limits.time_soft,
        .hard_add_expires_seconds = limits.time_hard,
        .soft_use_expires_seconds = limits.time_use_soft,
        .hard_use_expires_seconds = limits.time_use_hard,
    };
}

// Append an algorithm attribute: the fixed part `hdr` followed by the key.
fn addAlgoAttr(req: *nl.NetlinkRequest, attr_type: u16, comptime Hdr: type, hdr: Hdr, key: []const u8) void {
    var buf: [@sizeOf(Hdr) + max_algo_key_len]u8 = undefined;
    @memcpy(buf[0..@sizeOf(Hdr)], std.mem.asBytes(&hdr));
    @memcpy(buf[@sizeOf(Hdr)..][0..key.len], key);
    xfrm.addAttr(req, attr_type, buf[0 .. @sizeOf(Hdr) + key.len]);
}

// The NUL-padded name field of the algorithm structures.
fn algoName(algo: *const Algo) [64]u8 {
    var name: [64]u8 = @splat(0);
    @memcpy(name[0..algo.name_len], algo.getName());
    return name;
}

fn addMarkAttr(req: *nl.NetlinkRequest, mark: ?xfrm.Mark) void {
    const m = xfrm.markToWire(mark orelse return);
    xfrm.addAttr(req, xfrm.XFRMA_MARK, std.mem.asBytes(&m));
}

// Fill `req` with the xfrm_usersa_info and attributes of an XFRM_MSG_NEWSA
// or XFRM_MSG_UPDSA request.
pub fn buildStateRequest(req: *nl.NetlinkRequest, state: *const XfrmState) BuildError!void {
    if (state.spi == 0) return error.MissingSpi;

    var msg = try usersaInfo(state);
    if (state.esn) {
        if (state.replay_window == 0 and state.sa_dir != .out) return error.EsnWithoutReplayWindow;
        // The window of an ESN state travels in XFRMA_REPLAY_ESN_VAL.
        msg.flags |= xfrm.XFRM_STATE_ESN;
        msg.replay_window = 0;
    }
    msg.lft = limitsToLft(state.limits);
    req.addData(std.mem.asBytes(&msg));

    if (state.auth) |*a| {
        addAlgoAttr(req, xfrm.XFRMA_ALG_AUTH_TRUNC, xfrm.XfrmAlgoAuthHdr, .{
            .alg_name = algoName(a),
            .alg_key_len = @as(u32, a.key_len) * 8,
            .alg_trunc_len = a.truncate_len,
        }, a.getKey());
    }
    if (state.crypt) |*a| {
        addAlgoAttr(req, xfrm.XFRMA_ALG_CRYPT, xfrm.XfrmAlgoHdr, .{
            .alg_name = algoName(a),
            .alg_key_len = @as(u32, a.key_len) * 8,
        }, a.getKey());
    }
    if (state.aead) |*a| {
        addAlgoAttr(req, xfrm.XFRMA_ALG_AEAD, xfrm.XfrmAlgoAeadHdr, .{
            .alg_name = algoName(a),
            .alg_key_len = @as(u32, a.key_len) * 8,
            .alg_icv_len = a.icv_len,
        }, a.getKey());
    }
    if (state.comp) |*a| {
        addAlgoAttr(req, xfrm.XFRMA_ALG_COMP, xfrm.XfrmAlgoHdr, .{
            .alg_name = algoName(a),
            .alg_key_len = @as(u32, a.key_len) * 8,
        }, a.getKey());
    }
    if (state.encap) |e| {
        const tmpl = xfrm.XfrmEncapTmpl{
            .encap_type = @backingInt(e.type_),
            .encap_sport = std.mem.nativeToBig(u16, e.src_port),
            .encap_dport = std.mem.nativeToBig(u16, e.dst_port),
            .encap_oa = xfrm.addressToWire(e.original_address),
        };
        xfrm.addAttr(req, xfrm.XFRMA_ENCAP, std.mem.asBytes(&tmpl));
    }
    addMarkAttr(req, state.mark);
    if (state.esn) {
        // Only the fixed part is sent; the kernel allocates the bitmap of
        // `bmp_len` 32-bit words, enough for the window.
        const esn = xfrm.XfrmReplayStateEsn{
            .bmp_len = state.replay_window / 32 + @intFromBool(state.replay_window % 32 != 0),
            .replay_window = state.replay_window,
        };
        xfrm.addAttr(req, xfrm.XFRMA_REPLAY_ESN_VAL, std.mem.asBytes(&esn));
    }
    if (state.output_mark) |m| {
        xfrm.addAttr(req, xfrm.XFRMA_SET_MARK, &nl.uint32Attr(m.value));
        if (m.mask != 0) xfrm.addAttr(req, xfrm.XFRMA_SET_MARK_MASK, &nl.uint32Attr(m.mask));
    }
    if (state.oseq_may_wrap or state.dont_encap_dscp) {
        var extra: u32 = 0;
        if (state.dont_encap_dscp) extra |= xfrm.XFRM_SA_XFLAG_DONT_ENCAP_DSCP;
        if (state.oseq_may_wrap) extra |= xfrm.XFRM_SA_XFLAG_OSEQ_MAY_WRAP;
        xfrm.addAttr(req, xfrm.XFRMA_SA_EXTRA_FLAGS, &nl.uint32Attr(extra));
    }
    if (state.replay) |r| {
        const replay = xfrm.XfrmReplayState{ .oseq = r.oseq, .seq = r.seq, .bitmap = r.bitmap };
        xfrm.addAttr(req, xfrm.XFRMA_REPLAY_VAL, std.mem.asBytes(&replay));
    }
    if (state.offload) |o| {
        const offload = xfrm.XfrmUserOffload{ .ifindex = o.ifindex, .flags = o.flags };
        xfrm.addAttr(req, xfrm.XFRMA_OFFLOAD_DEV, std.mem.asBytes(&offload));
    }
    if (state.sa_dir != .unspec) xfrm.addAttr(req, xfrm.XFRMA_SA_DIR, &nl.uint8Attr(@backingInt(state.sa_dir)));
    if (state.ifid != 0) xfrm.addAttr(req, xfrm.XFRMA_IF_ID, &nl.uint32Attr(state.ifid));
    if (state.pcpu_num) |cpu| xfrm.addAttr(req, xfrm.XFRMA_SA_PCPU, &nl.uint32Attr(cpu));
}

// Fill `req` with the xfrm_usersa_id and attributes of an XFRM_MSG_GETSA or
// XFRM_MSG_DELSA request.
pub fn buildStateIdRequest(req: *nl.NetlinkRequest, state: *const XfrmState) BuildError!void {
    const msg = xfrm.XfrmUsersaId{
        .family = try xfrm.commonFamily(state.family, &.{ state.dst, state.src }, nl.FAMILY_V4),
        .daddr = xfrm.addressToWire(state.dst),
        .proto = @backingInt(state.proto),
        .spi = std.mem.nativeToBig(u32, state.spi),
    };
    req.addData(std.mem.asBytes(&msg));

    addMarkAttr(req, state.mark);
    // The kernel looks at the source address only for protocols without an
    // SPI (route2, hao).
    if (state.src != null) xfrm.addAttr(req, xfrm.XFRMA_SRCADDR, &xfrm.addressToWire(state.src));
    // Sent for completeness; the kernel does not look states up by ifid.
    if (state.ifid != 0) xfrm.addAttr(req, xfrm.XFRMA_IF_ID, &nl.uint32Attr(state.ifid));
}

// Fill `req` with the xfrm_userspi_info and attributes of an
// XFRM_MSG_ALLOCSPI request for an SPI from `min` to `max`.
pub fn buildAllocSpiRequest(req: *nl.NetlinkRequest, state: *const XfrmState, min: u32, max: u32) BuildError!void {
    const msg = xfrm.XfrmUserSpiInfo{ .info = try usersaInfo(state), .min = min, .max = max };
    req.addData(std.mem.asBytes(&msg));
    addMarkAttr(req, state.mark);
    if (state.ifid != 0) xfrm.addAttr(req, xfrm.XFRMA_IF_ID, &nl.uint32Attr(state.ifid));
    // An update of the reserved state must name the same direction and CPU.
    if (state.sa_dir != .unspec) xfrm.addAttr(req, xfrm.XFRMA_SA_DIR, &nl.uint8Attr(@backingInt(state.sa_dir)));
    if (state.pcpu_num) |cpu| xfrm.addAttr(req, xfrm.XFRMA_SA_PCPU, &nl.uint32Attr(cpu));
}

// Fill `req` with the xfrm_usersa_flush of an XFRM_MSG_FLUSHSA request.
pub fn buildStateFlushRequest(req: *nl.NetlinkRequest, proto: xfrm.Proto) void {
    // The one-byte structure is padded to the netlink alignment.
    const msg = [4]u8{ @backingInt(proto), 0, 0, 0 };
    req.addData(&msg);
}

// Decode the name and key of an algorithm attribute whose fixed part is
// `hdr_len` bytes long. Returns null for a truncated attribute. A key
// longer than max_algo_key_len is cut to that length.
fn parseAlgo(data: []const u8, hdr_len: usize) ?Algo {
    if (data.len < hdr_len) return null;
    const hdr = nl.bytesAsValue(xfrm.XfrmAlgoHdr, data);
    // The length is in bits; a partial last byte still takes a whole byte.
    const key_len = std.math.divCeil(usize, hdr.alg_key_len, 8) catch return null;
    if (key_len > data.len - hdr_len) return null;

    var algo = Algo{};
    const name_end = std.mem.indexOfScalar(u8, &hdr.alg_name, 0) orelse hdr.alg_name.len;
    algo.name_len = @intCast(@min(name_end, max_algo_name_len));
    @memcpy(algo.name[0..algo.name_len], hdr.alg_name[0..algo.name_len]);
    algo.key_len = @intCast(@min(key_len, max_algo_key_len));
    @memcpy(algo.key[0..algo.key_len], data[hdr_len..][0..algo.key_len]);
    return algo;
}

// Decode an XFRM_MSG_NEWSA payload (xfrm_usersa_info followed by
// attributes). Returns null for a message too short to hold the header.
pub fn parseStateMsg(data: []const u8) ?XfrmState {
    if (data.len < @sizeOf(xfrm.XfrmUsersaInfo)) return null;
    return parseStateParts(data[0..@sizeOf(xfrm.XfrmUsersaInfo)], data[@sizeOf(xfrm.XfrmUsersaInfo)..]);
}

// Decode a state from an xfrm_usersa_info and the attributes that describe
// it, for messages that carry the two apart. Returns null when `info` is
// too short. Malformed attributes are skipped.
pub fn parseStateParts(info: []const u8, attrs: []const u8) ?XfrmState {
    if (info.len < @sizeOf(xfrm.XfrmUsersaInfo)) return null;
    const msg = nl.bytesAsValue(xfrm.XfrmUsersaInfo, info);

    var state = XfrmState{
        .family = std.math.cast(u8, msg.family) orelse 0,
        .dst = xfrm.addressFromWire(msg.id.daddr, msg.family),
        .src = xfrm.addressFromWire(msg.saddr, msg.family),
        .proto = @fromBackingInt(msg.id.proto),
        .mode = @fromBackingInt(msg.mode),
        .spi = std.mem.bigToNative(u32, msg.id.spi),
        .reqid = msg.reqid,
        .replay_window = msg.replay_window,
        .limits = .{
            .byte_soft = msg.lft.soft_byte_limit,
            .byte_hard = msg.lft.hard_byte_limit,
            .packet_soft = msg.lft.soft_packet_limit,
            .packet_hard = msg.lft.hard_packet_limit,
            .time_soft = msg.lft.soft_add_expires_seconds,
            .time_hard = msg.lft.hard_add_expires_seconds,
            .time_use_soft = msg.lft.soft_use_expires_seconds,
            .time_use_hard = msg.lft.hard_use_expires_seconds,
        },
        .statistics = .{
            .replay_window = msg.stats.replay_window,
            .replay = msg.stats.replay,
            .failed = msg.stats.integrity_failed,
            .bytes = msg.curlft.bytes,
            .packets = msg.curlft.packets,
            .add_time = msg.curlft.add_time,
            .use_time = msg.curlft.use_time,
        },
        .esn = msg.flags & xfrm.XFRM_STATE_ESN != 0,
        .flags = msg.flags & ~xfrm.XFRM_STATE_ESN,
        .selector = xfrm.selectorFromWire(&msg.sel),
    };

    var iter = nl.parseAttrs(attrs);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            xfrm.XFRMA_ALG_AUTH => {
                // The kernel reports the authentication algorithm twice;
                // only XFRMA_ALG_AUTH_TRUNC has the truncation length.
                const algo = parseAlgo(attr.data, @sizeOf(xfrm.XfrmAlgoHdr)) orelse continue;
                if (state.auth == null) state.auth = algo;
            },
            xfrm.XFRMA_ALG_AUTH_TRUNC => {
                var algo = parseAlgo(attr.data, @sizeOf(xfrm.XfrmAlgoAuthHdr)) orelse continue;
                algo.truncate_len = nl.bytesAsValue(xfrm.XfrmAlgoAuthHdr, attr.data).alg_trunc_len;
                state.auth = algo;
            },
            xfrm.XFRMA_ALG_CRYPT => {
                state.crypt = parseAlgo(attr.data, @sizeOf(xfrm.XfrmAlgoHdr)) orelse continue;
            },
            xfrm.XFRMA_ALG_COMP => {
                state.comp = parseAlgo(attr.data, @sizeOf(xfrm.XfrmAlgoHdr)) orelse continue;
            },
            xfrm.XFRMA_ALG_AEAD => {
                var algo = parseAlgo(attr.data, @sizeOf(xfrm.XfrmAlgoAeadHdr)) orelse continue;
                algo.icv_len = nl.bytesAsValue(xfrm.XfrmAlgoAeadHdr, attr.data).alg_icv_len;
                state.aead = algo;
            },
            xfrm.XFRMA_ENCAP => {
                if (attr.data.len < @sizeOf(xfrm.XfrmEncapTmpl)) continue;
                const tmpl = nl.bytesAsValue(xfrm.XfrmEncapTmpl, attr.data);
                state.encap = .{
                    .type_ = @fromBackingInt(tmpl.encap_type),
                    .src_port = std.mem.bigToNative(u16, tmpl.encap_sport),
                    .dst_port = std.mem.bigToNative(u16, tmpl.encap_dport),
                    .original_address = xfrm.addressFromWire(tmpl.encap_oa, msg.family),
                };
            },
            xfrm.XFRMA_MARK => {
                if (attr.data.len < @sizeOf(xfrm.XfrmMark)) continue;
                const mark = nl.bytesAsValue(xfrm.XfrmMark, attr.data);
                state.mark = .{ .value = mark.v, .mask = mark.m };
            },
            xfrm.XFRMA_SA_EXTRA_FLAGS => {
                if (attr.data.len < 4) continue;
                const extra = nl.readUint32(attr.data);
                state.dont_encap_dscp = extra & xfrm.XFRM_SA_XFLAG_DONT_ENCAP_DSCP != 0;
                state.oseq_may_wrap = extra & xfrm.XFRM_SA_XFLAG_OSEQ_MAY_WRAP != 0;
            },
            xfrm.XFRMA_SET_MARK => {
                if (attr.data.len < 4) continue;
                var mark = state.output_mark orelse xfrm.Mark{};
                mark.value = nl.readUint32(attr.data);
                state.output_mark = mark;
            },
            xfrm.XFRMA_SET_MARK_MASK => {
                if (attr.data.len < 4) continue;
                var mark = state.output_mark orelse xfrm.Mark{};
                mark.mask = nl.readUint32(attr.data);
                if (mark.mask == std.math.maxInt(u32)) mark.mask = 0;
                state.output_mark = mark;
            },
            xfrm.XFRMA_SA_DIR => {
                if (attr.data.len >= 1) state.sa_dir = @fromBackingInt(attr.data[0]);
            },
            xfrm.XFRMA_IF_ID => {
                if (attr.data.len >= 4) state.ifid = nl.readUint32(attr.data);
            },
            xfrm.XFRMA_SA_PCPU => {
                if (attr.data.len >= 4) state.pcpu_num = nl.readUint32(attr.data);
            },
            xfrm.XFRMA_REPLAY_VAL => {
                if (attr.data.len < @sizeOf(xfrm.XfrmReplayState)) continue;
                const replay = nl.bytesAsValue(xfrm.XfrmReplayState, attr.data);
                state.replay = .{ .oseq = replay.oseq, .seq = replay.seq, .bitmap = replay.bitmap };
            },
            xfrm.XFRMA_REPLAY_ESN_VAL => {
                // The header's one-byte window does not describe ESN states.
                if (attr.data.len < @sizeOf(xfrm.XfrmReplayStateEsn)) continue;
                state.replay_window = nl.bytesAsValue(xfrm.XfrmReplayStateEsn, attr.data).replay_window;
            },
            xfrm.XFRMA_OFFLOAD_DEV => {
                if (attr.data.len < @sizeOf(xfrm.XfrmUserOffload)) continue;
                const offload = nl.bytesAsValue(xfrm.XfrmUserOffload, attr.data);
                state.offload = .{ .ifindex = offload.ifindex, .flags = offload.flags };
            },
            else => {},
        }
    }
    return state;
}
