// Socket diagnostics (NETLINK_SOCK_DIAG): query, and destroy, the sockets of
// the network namespace, the interface `ss` uses.
//
// Every operation takes a socket opened by the caller with
// `nl.NetlinkSocket.open(NETLINK_SOCK_DIAG)`. Dumps report every socket of the
// namespace to any user; a few attributes (the socket mark) and destroying a
// socket need CAP_NET_ADMIN. The kernel loads the per-family diag modules on
// demand; where it cannot, requests fail with ENOENT in `sock.last_errno`.

const std = @import("std");
const linux = std.os.linux;
const nl = @import("nl.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

// Netlink protocol of the sock_diag subsystem (also known as
// NETLINK_INET_DIAG).
pub const NETLINK_SOCK_DIAG: u32 = 4;

// Message types.
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub const SOCK_DESTROY: u16 = 21;

// Cookie value that matches any socket (INET_DIAG_NOCOOKIE in each half).
pub const INET_DIAG_NOCOOKIE: u32 = 0xFFFFFFFF;
pub const SOCK_ANY_COOKIE: u64 = 0xFFFFFFFF_FFFFFFFF;

// Address families and protocols of the requests.
pub const AF_UNIX: u8 = linux.AF.UNIX;
pub const AF_INET: u8 = linux.AF.INET;
pub const AF_INET6: u8 = linux.AF.INET6;
pub const AF_XDP: u8 = linux.AF.XDP;
pub const IPPROTO_TCP: u8 = linux.IPPROTO.TCP;
pub const IPPROTO_UDP: u8 = linux.IPPROTO.UDP;

// TCP socket states, as reported in the state field of inet and unix
// sockets and in `TCPInfo.state`.
pub const TCP_ESTABLISHED: u8 = 1;
pub const TCP_SYN_SENT: u8 = 2;
pub const TCP_SYN_RECV: u8 = 3;
pub const TCP_FIN_WAIT1: u8 = 4;
pub const TCP_FIN_WAIT2: u8 = 5;
pub const TCP_TIME_WAIT: u8 = 6;
pub const TCP_CLOSE: u8 = 7;
pub const TCP_CLOSE_WAIT: u8 = 8;
pub const TCP_LAST_ACK: u8 = 9;
pub const TCP_LISTEN: u8 = 10;
pub const TCP_CLOSING: u8 = 11;
pub const TCP_NEW_SYN_RECV: u8 = 12;
pub const TCP_BOUND_INACTIVE: u8 = 13;
pub const TCP_MAX_STATES: u8 = 14;

// State mask of the dumps by family: one bit per state up to TCP_CLOSING.
pub const TCPF_ALL: u32 = 0xfff;
// State mask with every bit set.
pub const ALL_STATES: u32 = 0xFFFFFFFF;

// Timer kinds reported in `Socket.timer`.
pub const IDIAG_TIMER_OFF: u8 = 0;
pub const IDIAG_TIMER_ON: u8 = 1;
pub const IDIAG_TIMER_KEEPALIVE: u8 = 2;
pub const IDIAG_TIMER_TIMEWAIT: u8 = 3;
pub const IDIAG_TIMER_PROBE0: u8 = 4;
pub const IDIAG_TIMER_DELACK: u8 = 5;

// INET_DIAG_* attribute types. The first eight are also extensions a request
// can ask for; see `inetDiagExt`.
pub const INET_DIAG_NONE: u16 = 0;
pub const INET_DIAG_MEMINFO: u16 = 1;
pub const INET_DIAG_INFO: u16 = 2;
pub const INET_DIAG_VEGASINFO: u16 = 3;
pub const INET_DIAG_CONG: u16 = 4;
pub const INET_DIAG_TOS: u16 = 5;
pub const INET_DIAG_TCLASS: u16 = 6;
pub const INET_DIAG_SKMEMINFO: u16 = 7;
pub const INET_DIAG_SHUTDOWN: u16 = 8;
pub const INET_DIAG_DCTCPINFO: u16 = 9;
pub const INET_DIAG_PROTOCOL: u16 = 10;
pub const INET_DIAG_SKV6ONLY: u16 = 11;
pub const INET_DIAG_LOCALS: u16 = 12;
pub const INET_DIAG_PEERS: u16 = 13;
pub const INET_DIAG_PAD: u16 = 14;
pub const INET_DIAG_MARK: u16 = 15;
pub const INET_DIAG_BBRINFO: u16 = 16;
pub const INET_DIAG_CLASS_ID: u16 = 17;
pub const INET_DIAG_MD5SIG: u16 = 18;
pub const INET_DIAG_ULP_INFO: u16 = 19;
pub const INET_DIAG_SK_BPF_STORAGES: u16 = 20;
pub const INET_DIAG_CGROUP_ID: u16 = 21;
pub const INET_DIAG_SOCKOPT: u16 = 22;
pub const INET_DIAG_MAX: u16 = 22;

// Socket shutdown bits (INET_DIAG_SHUTDOWN, UNIX_DIAG_SHUTDOWN).
pub const RCV_SHUTDOWN: u8 = 1;
pub const SEND_SHUTDOWN: u8 = 2;

// Longest congestion control name, including the trailing NUL.
pub const TCP_CA_NAME_MAX: usize = 16;

// UNIX_DIAG_* attribute types.
pub const UNIX_DIAG_NAME: u16 = 0;
pub const UNIX_DIAG_VFS: u16 = 1;
pub const UNIX_DIAG_PEER: u16 = 2;
pub const UNIX_DIAG_ICONS: u16 = 3;
pub const UNIX_DIAG_RQLEN: u16 = 4;
pub const UNIX_DIAG_MEMINFO: u16 = 5;
pub const UNIX_DIAG_SHUTDOWN: u16 = 6;
pub const UNIX_DIAG_UID: u16 = 7;
pub const UNIX_DIAG_MAX: u16 = 7;

// What a unix socket request asks the kernel to report.
pub const UDIAG_SHOW_NAME: u32 = 0x01;
pub const UDIAG_SHOW_VFS: u32 = 0x02;
pub const UDIAG_SHOW_PEER: u32 = 0x04;
pub const UDIAG_SHOW_ICONS: u32 = 0x08;
pub const UDIAG_SHOW_RQLEN: u32 = 0x10;
pub const UDIAG_SHOW_MEMINFO: u32 = 0x20;
pub const UDIAG_SHOW_UID: u32 = 0x40;
pub const UDIAG_SHOW_ALL: u32 = 0x7f;

// Longest unix socket name (sun_path).
pub const UNIX_PATH_MAX: usize = 108;
// Pending connections kept per unix listener; see `UnixDiagInfoResp.icons`.
pub const max_unix_icons: usize = 32;

// What an XDP socket request asks the kernel to report.
pub const XDP_SHOW_INFO: u32 = 1 << 0;
pub const XDP_SHOW_RING_CFG: u32 = 1 << 1;
pub const XDP_SHOW_UMEM: u32 = 1 << 2;
pub const XDP_SHOW_MEMINFO: u32 = 1 << 3;
pub const XDP_SHOW_STATS: u32 = 1 << 4;

// XDP_DIAG_* attribute types.
pub const XDP_DIAG_NONE: u16 = 0;
pub const XDP_DIAG_INFO: u16 = 1;
pub const XDP_DIAG_UID: u16 = 2;
pub const XDP_DIAG_RX_RING: u16 = 3;
pub const XDP_DIAG_TX_RING: u16 = 4;
pub const XDP_DIAG_UMEM: u16 = 5;
pub const XDP_DIAG_UMEM_FILL_RING: u16 = 6;
pub const XDP_DIAG_UMEM_COMPLETION_RING: u16 = 7;
pub const XDP_DIAG_MEMINFO: u16 = 8;
pub const XDP_DIAG_STATS: u16 = 9;
pub const XDP_DIAG_MAX: u16 = 9;

// `XDPDiagUmem.flags`: the umem is used in zero-copy mode.
pub const XDP_DU_F_ZEROCOPY: u32 = 1 << 0;

// --- Wire structures ---------------------------------------------------------

// struct inet_diag_sockid. Ports and addresses are in network byte order; an
// IPv4 address occupies the first four bytes of its field.
pub const InetDiagSockId = extern struct {
    sport: [2]u8 = @splat(0),
    dport: [2]u8 = @splat(0),
    src: [16]u8 = @splat(0),
    dst: [16]u8 = @splat(0),
    if_: u32 = 0,
    cookie: [2]u32 = @splat(0),
};

// struct inet_diag_req_v2.
pub const InetDiagReqV2 = extern struct {
    family: u8 = 0,
    protocol: u8 = 0,
    ext: u8 = 0,
    pad: u8 = 0,
    states: u32 = 0,
    id: InetDiagSockId = .{},
};

// struct inet_diag_msg.
pub const InetDiagMsg = extern struct {
    family: u8 = 0,
    state: u8 = 0,
    timer: u8 = 0,
    retrans: u8 = 0,
    id: InetDiagSockId = .{},
    expires: u32 = 0,
    rqueue: u32 = 0,
    wqueue: u32 = 0,
    uid: u32 = 0,
    inode: u32 = 0,
};

// struct unix_diag_req.
pub const UnixDiagReq = extern struct {
    family: u8 = AF_UNIX,
    protocol: u8 = 0,
    pad: u16 = 0,
    states: u32 = 0,
    ino: u32 = 0,
    show: u32 = 0,
    cookie: [2]u32 = @splat(0),
};

// struct unix_diag_msg.
pub const UnixDiagMsg = extern struct {
    family: u8 = 0,
    type_: u8 = 0,
    state: u8 = 0,
    pad: u8 = 0,
    ino: u32 = 0,
    cookie: [2]u32 = @splat(0),
};

// struct xdp_diag_req.
pub const XdpDiagReq = extern struct {
    family: u8 = AF_XDP,
    protocol: u8 = 0,
    pad: u16 = 0,
    ino: u32 = 0,
    show: u32 = 0,
    cookie: [2]u32 = @splat(0),
};

// struct xdp_diag_msg.
pub const XdpDiagMsg = extern struct {
    family: u8 = 0,
    type_: u8 = 0,
    pad: u16 = 0,
    ino: u32 = 0,
    cookie: [2]u32 = @splat(0),
};

// struct tcp_bbr_info, the payload of INET_DIAG_BBRINFO.
pub const TcpBbrInfoWire = extern struct {
    bw_lo: u32 = 0,
    bw_hi: u32 = 0,
    min_rtt: u32 = 0,
    pacing_gain: u32 = 0,
    cwnd_gain: u32 = 0,
};

// --- Decoded types -----------------------------------------------------------

// struct tcp_info, in the kernel's layout. Kernels older than the fields at
// the end send a shorter structure; the fields they do not send are zero.
pub const TCPInfo = extern struct {
    state: u8 = 0,
    ca_state: u8 = 0,
    retransmits: u8 = 0,
    probes: u8 = 0,
    backoff: u8 = 0,
    options: u8 = 0,
    // Bit fields: send and receive window scale. See sndWscale, rcvWscale.
    wscale: u8 = 0,
    // Bit fields: see deliveryRateAppLimited, fastopenClientFail.
    flags: u8 = 0,

    rto: u32 = 0,
    ato: u32 = 0,
    snd_mss: u32 = 0,
    rcv_mss: u32 = 0,

    unacked: u32 = 0,
    sacked: u32 = 0,
    lost: u32 = 0,
    retrans: u32 = 0,
    fackets: u32 = 0,

    last_data_sent: u32 = 0,
    last_ack_sent: u32 = 0,
    last_data_recv: u32 = 0,
    last_ack_recv: u32 = 0,

    pmtu: u32 = 0,
    rcv_ssthresh: u32 = 0,
    rtt: u32 = 0,
    rttvar: u32 = 0,
    snd_ssthresh: u32 = 0,
    snd_cwnd: u32 = 0,
    advmss: u32 = 0,
    reordering: u32 = 0,

    rcv_rtt: u32 = 0,
    rcv_space: u32 = 0,

    total_retrans: u32 = 0,

    pacing_rate: u64 = 0,
    max_pacing_rate: u64 = 0,
    bytes_acked: u64 = 0,
    bytes_received: u64 = 0,
    segs_out: u32 = 0,
    segs_in: u32 = 0,

    notsent_bytes: u32 = 0,
    min_rtt: u32 = 0,
    data_segs_in: u32 = 0,
    data_segs_out: u32 = 0,

    delivery_rate: u64 = 0,

    // Microseconds busy sending, limited by the receive window, and limited
    // by the send buffer.
    busy_time: u64 = 0,
    rwnd_limited: u64 = 0,
    sndbuf_limited: u64 = 0,

    delivered: u32 = 0,
    delivered_ce: u32 = 0,

    bytes_sent: u64 = 0,
    bytes_retrans: u64 = 0,
    dsack_dups: u32 = 0,
    reord_seen: u32 = 0,

    rcv_ooopack: u32 = 0,

    // The peer's and the local advertised receive window, in bytes.
    snd_wnd: u32 = 0,
    rcv_wnd: u32 = 0,

    rehash: u32 = 0,

    total_rto: u16 = 0,
    total_rto_recoveries: u16 = 0,
    total_rto_time: u32 = 0,
    received_ce: u32 = 0,
    delivered_e1_bytes: u32 = 0,
    delivered_e0_bytes: u32 = 0,
    delivered_ce_bytes: u32 = 0,
    received_e1_bytes: u32 = 0,
    received_e0_bytes: u32 = 0,
    received_ce_bytes: u32 = 0,
    // Bit fields: see ecnMode, accecnOptSeen, accecnFailMode, options2.
    ecn_bits: u32 = 0,

    // C bit fields are allocated from the least significant bit on
    // little-endian targets and from the most significant bit on big-endian
    // ones.
    fn bits(comptime Word: type, word: Word, comptime offset: comptime_int, comptime width: comptime_int) Word {
        const total = @bitSizeOf(Word);
        const shift = if (native_endian == .little) offset else total - offset - width;
        const mask: Word = (1 << width) - 1;
        return (word >> shift) & mask;
    }

    pub fn sndWscale(self: *const TCPInfo) u8 {
        return bits(u8, self.wscale, 0, 4);
    }

    pub fn rcvWscale(self: *const TCPInfo) u8 {
        return bits(u8, self.wscale, 4, 4);
    }

    pub fn deliveryRateAppLimited(self: *const TCPInfo) bool {
        return bits(u8, self.flags, 0, 1) != 0;
    }

    pub fn fastopenClientFail(self: *const TCPInfo) u8 {
        return bits(u8, self.flags, 1, 2);
    }

    pub fn ecnMode(self: *const TCPInfo) u32 {
        return bits(u32, self.ecn_bits, 0, 2);
    }

    pub fn accecnOptSeen(self: *const TCPInfo) u32 {
        return bits(u32, self.ecn_bits, 2, 2);
    }

    pub fn accecnFailMode(self: *const TCPInfo) u32 {
        return bits(u32, self.ecn_bits, 4, 4);
    }

    pub fn options2(self: *const TCPInfo) u32 {
        return bits(u32, self.ecn_bits, 8, 24);
    }
};

// BBR congestion control state (INET_DIAG_BBRINFO).
pub const TCPBBRInfo = struct {
    // Bandwidth estimate in bytes per second.
    bw: u64 = 0,
    // Minimum round trip time in microseconds.
    min_rtt: u32 = 0,
    // Gains, shifted left by eight bits.
    pacing_gain: u32 = 0,
    cwnd_gain: u32 = 0,
};

// struct tcpvegas_info (INET_DIAG_VEGASINFO).
pub const TCPVegasInfo = extern struct {
    enabled: u32 = 0,
    rttcnt: u32 = 0,
    rtt: u32 = 0,
    minrtt: u32 = 0,
};

// struct tcp_dctcp_info (INET_DIAG_DCTCPINFO).
pub const TCPDCTCPInfo = extern struct {
    enabled: u16 = 0,
    ce_state: u16 = 0,
    alpha: u32 = 0,
    ab_ecn: u32 = 0,
    ab_tot: u32 = 0,
};

// struct inet_diag_meminfo (INET_DIAG_MEMINFO).
pub const MemInfo = extern struct {
    rmem: u32 = 0,
    wmem: u32 = 0,
    fmem: u32 = 0,
    tmem: u32 = 0,
};

// The SK_MEMINFO_* array (INET_DIAG_SKMEMINFO, UNIX_DIAG_MEMINFO,
// XDP_DIAG_MEMINFO). Entries a kernel does not send are zero.
pub const SkMemInfo = extern struct {
    rmem_alloc: u32 = 0,
    rcvbuf: u32 = 0,
    wmem_alloc: u32 = 0,
    sndbuf: u32 = 0,
    fwd_alloc: u32 = 0,
    wmem_queued: u32 = 0,
    optmem: u32 = 0,
    backlog: u32 = 0,
    drops: u32 = 0,
};

// struct inet_diag_sockopt (INET_DIAG_SOCKOPT): socket option flags.
pub const InetDiagSockopt = struct {
    recverr: bool = false,
    is_icsk: bool = false,
    freebind: bool = false,
    hdrincl: bool = false,
    mc_loop: bool = false,
    transparent: bool = false,
    mc_all: bool = false,
    nodefrag: bool = false,
    bind_address_no_port: bool = false,
    recverr_rfc4884: bool = false,
    defer_connect: bool = false,
};

// An address and port of an inet socket.
pub const Endpoint = struct {
    ip: nl.Address,
    port: u16,
};

// SocketID identifies a single inet socket. Ports are in host byte order.
pub const SocketID = struct {
    source_port: u16 = 0,
    destination_port: u16 = 0,
    source: nl.Address = .{ .v4 = @splat(0) },
    destination: nl.Address = .{ .v4 = @splat(0) },
    interface: u32 = 0,
    // The socket cookie, low half first. The default matches any socket.
    cookie: [2]u32 = @splat(INET_DIAG_NOCOOKIE),

    pub fn cookie64(self: *const SocketID) u64 {
        return joinCookie(self.cookie);
    }
};

// Socket is the description of an inet socket every request returns.
pub const Socket = struct {
    family: u8 = 0,
    // TCP_* state.
    state: u8 = 0,
    // IDIAG_TIMER_* kind of the pending timer and the time until it fires,
    // in milliseconds.
    timer: u8 = 0,
    retrans: u8 = 0,
    id: SocketID = .{},
    expires: u32 = 0,
    // Bytes waiting to be read and waiting to be sent. A listener reports
    // the lengths of its accept queue and of its backlog instead.
    rqueue: u32 = 0,
    wqueue: u32 = 0,
    uid: u32 = 0,
    inode: u32 = 0,
};

// An inet socket with the attributes the kernel sent about it. Which ones it
// sends depends on the extensions requested, on the protocol and on the
// caller's privileges; the others stay null.
pub const InetDiagInfoResp = struct {
    inet_diag_msg: Socket = .{},
    tcp_info: ?TCPInfo = null,
    // Number of bytes of tcp_info the kernel sent.
    tcp_info_len: u16 = 0,
    tcp_bbr_info: ?TCPBBRInfo = null,
    tcp_vegas_info: ?TCPVegasInfo = null,
    tcp_dctcp_info: ?TCPDCTCPInfo = null,
    memory: ?MemInfo = null,
    sk_mem_info: ?SkMemInfo = null,
    tos: ?u8 = null,
    tclass: ?u8 = null,
    // RCV_SHUTDOWN | SEND_SHUTDOWN.
    shutdown: ?u8 = null,
    // Transport protocol; only sent where the request does not imply it.
    protocol: ?u8 = null,
    v6only: ?bool = null,
    // Socket mark; only reported to CAP_NET_ADMIN.
    mark: ?u32 = null,
    class_id: ?u32 = null,
    cgroup_id: ?u64 = null,
    sockopt: ?InetDiagSockopt = null,
    cong: [TCP_CA_NAME_MAX]u8 = @splat(0),
    cong_len: u8 = 0,

    // Name of the congestion control algorithm, empty when not reported.
    pub fn getCong(self: *const InetDiagInfoResp) []const u8 {
        return self.cong[0..self.cong_len];
    }
};

pub const InetDiagTCPInfoResp = InetDiagInfoResp;
pub const InetDiagUDPInfoResp = InetDiagInfoResp;

// UnixSocket is the description of a unix socket every request returns.
pub const UnixSocket = struct {
    family: u8 = 0,
    // SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET.
    type_: u8 = 0,
    // TCP_LISTEN for a listener, TCP_ESTABLISHED for a connected socket,
    // TCP_CLOSE otherwise.
    state: u8 = 0,
    inode: u32 = 0,
    cookie: [2]u32 = @splat(0),

    pub fn cookie64(self: *const UnixSocket) u64 {
        return joinCookie(self.cookie);
    }
};

// struct unix_diag_rqlen. A listener reports the number of pending
// connections and its backlog; other sockets report the bytes waiting to be
// read and the bytes sent that the peer has not read yet.
pub const QueueInfo = extern struct {
    rqueue: u32 = 0,
    wqueue: u32 = 0,
};

// struct unix_diag_vfs: the inode and device of the file a socket is bound
// to.
pub const UnixDiagVfs = extern struct {
    ino: u32 = 0,
    dev: u32 = 0,
};

// A unix socket with the attributes requested by the show flags.
pub const UnixDiagInfoResp = struct {
    diag_msg: UnixSocket = .{},
    name: [UNIX_PATH_MAX]u8 = @splat(0),
    name_len: u8 = 0,
    has_name: bool = false,
    // Inode of the peer socket.
    peer: ?u32 = null,
    queue: ?QueueInfo = null,
    shutdown: ?u8 = null,
    vfs: ?UnixDiagVfs = null,
    // Inodes of the connections waiting to be accepted. `icons_total` counts
    // all of them; only the first `max_unix_icons` are kept.
    icons: [max_unix_icons]u32 = @splat(0),
    icons_len: u8 = 0,
    icons_total: u32 = 0,
    has_icons: bool = false,
    mem_info: ?SkMemInfo = null,
    uid: ?u32 = null,

    // The name the socket is bound to, null when unbound or not requested.
    // A path name comes without its terminating NUL; an abstract name keeps
    // its leading NUL byte.
    pub fn getName(self: *const UnixDiagInfoResp) ?[]const u8 {
        if (!self.has_name) return null;
        return self.name[0..self.name_len];
    }

    // The pending connections kept, null for a socket that is not listening
    // or when not requested.
    pub fn getIcons(self: *const UnixDiagInfoResp) ?[]const u32 {
        if (!self.has_icons) return null;
        return self.icons[0..self.icons_len];
    }
};

// XDPSocket is the description of an AF_XDP socket every request returns.
pub const XDPSocket = struct {
    family: u8 = 0,
    type_: u8 = 0,
    ino: u32 = 0,
    cookie: [2]u32 = @splat(0),

    pub fn cookie64(self: *const XDPSocket) u64 {
        return joinCookie(self.cookie);
    }
};

// struct xdp_diag_umem: the umem attached to an XDP socket.
pub const XDPDiagUmem = extern struct {
    size: u64 = 0,
    id: u32 = 0,
    num_pages: u32 = 0,
    chunk_size: u32 = 0,
    headroom: u32 = 0,
    ifindex: u32 = 0,
    queue_id: u32 = 0,
    flags: u32 = 0,
    refs: u32 = 0,
};

// struct xdp_diag_stats: ring statistics of an XDP socket.
pub const XDPDiagStats = extern struct {
    rx_dropped: u64 = 0,
    rx_invalid: u64 = 0,
    rx_full: u64 = 0,
    fill_ring_empty: u64 = 0,
    tx_invalid: u64 = 0,
    tx_ring_empty: u64 = 0,
};

pub const XDPInfo = struct {
    // Interface and queue the socket is bound to, 0 when unbound.
    ifindex: u32 = 0,
    queue_id: u32 = 0,
    uid: u32 = 0,
    // Ring sizes in descriptors, 0 for a ring that is not set up.
    rx_ring_entries: u32 = 0,
    tx_ring_entries: u32 = 0,
    umem_fill_ring_entries: u32 = 0,
    umem_completion_ring_entries: u32 = 0,
    umem: ?XDPDiagUmem = null,
    stats: ?XDPDiagStats = null,
    mem_info: ?SkMemInfo = null,
};

pub const XDPDiagInfoResp = struct {
    xdp_diag_msg: XDPSocket = .{},
    xdp_info: XDPInfo = .{},
};

pub const SockDiagError = error{
    NetlinkError,
    SendFailed,
    RecvFailed,
    ShortRead,
    WrongSenderPid,
    InvalidMessage,
    OutOfMemory,
    DumpInterrupted,
    RequestTooLarge,
    // An address does not fit the address family of the request.
    FamilyMismatch,
    // No socket matches.
    NotFound,
    // More than one socket matches.
    MultipleMatches,
};

// --- Requests ----------------------------------------------------------------

// The fields of an inet socket request (SOCK_DIAG_BY_FAMILY or SOCK_DESTROY).
pub const InetDiagRequest = struct {
    // AF_INET or AF_INET6.
    family: u8,
    // IPPROTO_TCP, IPPROTO_UDP, ...
    protocol: u8,
    // Extensions to report; combine `inetDiagExt` values.
    ext: u8 = 0,
    // Bit mask of the TCP_* states to dump.
    states: u32 = 0,
    // A dump reports the sockets whose ports equal the non-zero ports given
    // here; the other operations name one socket with all of the fields.
    id: SocketID = .{},
};

// The request bit of an extension, for the attributes INET_DIAG_MEMINFO to
// INET_DIAG_SHUTDOWN. The congestion control details (INET_DIAG_BBRINFO,
// INET_DIAG_DCTCPINFO) are requested as INET_DIAG_VEGASINFO and the class id
// as INET_DIAG_TCLASS.
pub fn inetDiagExt(comptime attr: u16) u8 {
    if (attr < INET_DIAG_MEMINFO or attr > INET_DIAG_SHUTDOWN) @compileError("not a requestable extension");
    return 1 << (attr - 1);
}

// Extensions of the dumps with details: congestion control details and
// tcp_info, plus the memory counters for UDP.
pub const tcp_info_ext: u8 = (1 << (INET_DIAG_VEGASINFO - 1)) | (1 << (INET_DIAG_INFO - 1));
pub const udp_info_ext: u8 = tcp_info_ext | (1 << (INET_DIAG_MEMINFO - 1));

// What unixSocketDiagInfo asks for.
pub const unix_info_show: u32 = UDIAG_SHOW_NAME | UDIAG_SHOW_PEER | UDIAG_SHOW_RQLEN;
// What socketDiagXDP asks for.
pub const xdp_info_show: u32 = XDP_SHOW_INFO | XDP_SHOW_RING_CFG | XDP_SHOW_UMEM | XDP_SHOW_STATS;

// The address field of a socket id. In an IPv6 request an IPv4 address is
// sent v4-mapped, except the unspecified one, which stays all zeros. In an
// IPv4 request only IPv4 and v4-mapped addresses fit.
fn sockIdAddress(family: u8, addr: nl.Address) error{FamilyMismatch}![16]u8 {
    var out: [16]u8 = @splat(0);
    if (family == AF_INET6) {
        if (addr == .v6 or !addr.isZero()) out = addr.toV4Mapped().v6;
        return out;
    }
    switch (addr.unmapV4()) {
        .v4 => |a| out[0..4].* = a,
        .v6 => if (!addr.isZero()) return error.FamilyMismatch,
    }
    return out;
}

// Fill `req` with the inet_diag_req_v2 of an inet socket request.
pub fn buildInetDiagRequest(req: *nl.NetlinkRequest, r: *const InetDiagRequest) error{FamilyMismatch}!void {
    var msg = InetDiagReqV2{
        .family = r.family,
        .protocol = r.protocol,
        .ext = r.ext,
        .states = r.states,
        .id = .{
            .src = try sockIdAddress(r.family, r.id.source),
            .dst = try sockIdAddress(r.family, r.id.destination),
            .if_ = r.id.interface,
            .cookie = r.id.cookie,
        },
    };
    std.mem.writeInt(u16, &msg.id.sport, r.id.source_port, .big);
    std.mem.writeInt(u16, &msg.id.dport, r.id.destination_port, .big);
    req.addData(std.mem.asBytes(&msg));
}

// The request that names the socket with the given local and remote
// endpoints. The family is IPv4 when both addresses are IPv4 or v4-mapped
// and IPv6 otherwise.
pub fn endpointsRequest(protocol: u8, local: Endpoint, remote: Endpoint) InetDiagRequest {
    const l = local.ip.unmapV4();
    const r = remote.ip.unmapV4();
    const v4 = l == .v4 and r == .v4;
    return .{
        .family = if (v4) AF_INET else AF_INET6,
        .protocol = protocol,
        .id = .{
            .source_port = local.port,
            .destination_port = remote.port,
            .source = if (v4) l else local.ip,
            .destination = if (v4) r else remote.ip,
        },
    };
}

// The fields of a unix socket request.
pub const UnixDiagRequest = struct {
    // Bit mask of the TCP_* states to dump.
    states: u32 = ALL_STATES,
    // UDIAG_SHOW_* flags.
    show: u32 = 0,
    // Inode and cookie of the socket; only used by a request for one socket.
    ino: u32 = 0,
    cookie: [2]u32 = @splat(INET_DIAG_NOCOOKIE),
};

// Fill `req` with the unix_diag_req of a unix socket request.
pub fn buildUnixDiagRequest(req: *nl.NetlinkRequest, r: *const UnixDiagRequest) void {
    var msg = UnixDiagReq{
        .states = r.states,
        .ino = r.ino,
        .show = r.show,
        .cookie = r.cookie,
    };
    req.addData(std.mem.asBytes(&msg));
}

// The fields of an XDP socket request.
pub const XDPDiagRequest = struct {
    // XDP_SHOW_* flags.
    show: u32 = 0,
    // Inode and cookie of the socket. The kernel ignores them in a dump.
    ino: u32 = 0,
    cookie: [2]u32 = @splat(INET_DIAG_NOCOOKIE),
};

// Fill `req` with the xdp_diag_req of an XDP socket request.
pub fn buildXDPDiagRequest(req: *nl.NetlinkRequest, r: *const XDPDiagRequest) void {
    var msg = XdpDiagReq{
        .ino = r.ino,
        .show = r.show,
        .cookie = r.cookie,
    };
    req.addData(std.mem.asBytes(&msg));
}

// --- Operations --------------------------------------------------------------

// socketGet returns the socket with the given local and remote endpoints.
// `protocol` is IPPROTO_TCP or IPPROTO_UDP. An unconnected socket has the
// unspecified address and port 0 as its remote endpoint. IPv4 endpoints also
// find an IPv6 socket that talks IPv4 through v4-mapped addresses.
// Equivalent to: `ss -n src $local dst $remote`
pub fn socketGet(sock: *nl.NetlinkSocket, protocol: u8, local: Endpoint, remote: Endpoint) SockDiagError!Socket {
    var r = endpointsRequest(protocol, local, remote);
    r.states = ALL_STATES;
    const allocator = std.heap.page_allocator;
    var found: ?Socket = null;

    // A dump reports the sockets of one address family. IPv4 endpoints can
    // belong to an IPv6 socket too, IPv6 endpoints only to an IPv6 socket.
    const families = [_]u8{ AF_INET, AF_INET6 };
    for (families[if (r.family == AF_INET) 0 else 1..]) |family| {
        r.family = family;
        var req = nl.NetlinkRequest.init(SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
        try buildInetDiagRequest(&req, &r);

        const msgs = try req.executeAlloc(sock, allocator);
        defer freeMsgs(allocator, msgs);

        // The kernel selects by port only; the addresses are compared here.
        for (msgs) |data| {
            const s = parseSocketMsg(data) orelse continue;
            if (!socketHasEndpoints(&s, local, remote)) continue;
            if (found != null) return error.MultipleMatches;
            found = s;
        }
    }
    return found orelse error.NotFound;
}

// Whether `s` has exactly the given endpoints. IPv4 and v4-mapped IPv6
// addresses compare equal.
pub fn socketHasEndpoints(s: *const Socket, local: Endpoint, remote: Endpoint) bool {
    return s.id.source_port == local.port and
        s.id.destination_port == remote.port and
        s.id.source.unmapV4().eql(local.ip.unmapV4()) and
        s.id.destination.unmapV4().eql(remote.ip.unmapV4());
}

// socketDestroy closes the socket with the given local and remote endpoints,
// as if the connection had been aborted: pending and later calls on it fail
// with ECONNABORTED and a TCP peer receives a reset. Needs CAP_NET_ADMIN and a
// kernel built with CONFIG_INET_DIAG_DESTROY. Only a socket with exactly these
// endpoints is closed: error.NotFound when there is none,
// error.MultipleMatches when several share them.
// Equivalent to: `ss -K src $local dst $remote`
pub fn socketDestroy(sock: *nl.NetlinkSocket, protocol: u8, local: Endpoint, remote: Endpoint) SockDiagError!void {
    // The kernel looks the socket up like the receiver of a packet: without a
    // connection between the endpoints it settles for the listener, or the
    // unconnected UDP socket, on the local port. The cookie ties the request
    // to the one socket meant, and a socket bound to a device is only found
    // with its interface.
    const target = try socketGet(sock, protocol, local, remote);
    var req = nl.NetlinkRequest.init(SOCK_DESTROY, nl.NLM_F_ACK);
    try buildInetDiagRequest(&req, &.{ .family = target.family, .protocol = protocol, .id = target.id });
    req.executeDiscard(sock) catch |err| {
        // The socket was closed since it was looked up.
        if (err == error.NetlinkError and sock.last_errno == @backingInt(linux.E.NOENT)) return error.NotFound;
        return err;
    };
}

// socketDiagInet dumps the inet sockets selected by `r` with the attributes
// of the extensions it requests. The caller frees the slice.
pub fn socketDiagInet(
    sock: *nl.NetlinkSocket,
    r: *const InetDiagRequest,
    allocator: std.mem.Allocator,
) SockDiagError![]InetDiagInfoResp {
    var req = nl.NetlinkRequest.init(SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try buildInetDiagRequest(&req, r);
    return dump(InetDiagInfoResp, sock, &req, allocator, parseInetDiagMsg);
}

fn socketDiagInetBasic(
    sock: *nl.NetlinkSocket,
    family: u8,
    protocol: u8,
    allocator: std.mem.Allocator,
) SockDiagError![]Socket {
    var req = nl.NetlinkRequest.init(SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    try buildInetDiagRequest(&req, &.{ .family = family, .protocol = protocol, .ext = tcp_info_ext, .states = TCPF_ALL });
    return dump(Socket, sock, &req, allocator, parseSocketMsg);
}

// socketDiagTCPInfo lists the TCP sockets of an address family with their
// tcp_info and congestion control details. The caller frees the slice.
// Equivalent to: `ss -t -a -i`
pub fn socketDiagTCPInfo(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) SockDiagError![]InetDiagTCPInfoResp {
    return socketDiagInet(sock, &.{ .family = family, .protocol = IPPROTO_TCP, .ext = tcp_info_ext, .states = TCPF_ALL }, allocator);
}

// socketDiagTCP lists the TCP sockets of an address family. The caller frees
// the slice.
// Equivalent to: `ss -t -a`
pub fn socketDiagTCP(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) SockDiagError![]Socket {
    return socketDiagInetBasic(sock, family, IPPROTO_TCP, allocator);
}

// socketDiagUDPInfo lists the UDP sockets of an address family with their
// memory counters. The caller frees the slice.
// Equivalent to: `ss -u -a -m`
pub fn socketDiagUDPInfo(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) SockDiagError![]InetDiagUDPInfoResp {
    return socketDiagInet(sock, &.{ .family = family, .protocol = IPPROTO_UDP, .ext = udp_info_ext, .states = TCPF_ALL }, allocator);
}

// socketDiagUDP lists the UDP sockets of an address family. The caller frees
// the slice.
// Equivalent to: `ss -u -a`
pub fn socketDiagUDP(sock: *nl.NetlinkSocket, family: u8, allocator: std.mem.Allocator) SockDiagError![]Socket {
    return socketDiagInetBasic(sock, family, IPPROTO_UDP, allocator);
}

// unixSocketDiagInfo lists the unix sockets with their name, peer and queue
// lengths. The caller frees the slice.
// Equivalent to: `ss -x -a`
pub fn unixSocketDiagInfo(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) SockDiagError![]UnixDiagInfoResp {
    return unixSocketDiagShow(sock, unix_info_show, allocator);
}

// unixSocketDiagShow lists the unix sockets with the attributes selected by
// the UDIAG_SHOW_* flags in `show`. The caller frees the slice.
pub fn unixSocketDiagShow(sock: *nl.NetlinkSocket, show: u32, allocator: std.mem.Allocator) SockDiagError![]UnixDiagInfoResp {
    var req = nl.NetlinkRequest.init(SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    buildUnixDiagRequest(&req, &.{ .show = show });
    return dump(UnixDiagInfoResp, sock, &req, allocator, parseUnixDiagMsg);
}

// unixSocketDiag lists the unix sockets. The caller frees the slice.
pub fn unixSocketDiag(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) SockDiagError![]UnixSocket {
    var req = nl.NetlinkRequest.init(SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    buildUnixDiagRequest(&req, &.{});
    return dump(UnixSocket, sock, &req, allocator, parseUnixSocketMsg);
}

// socketDiagXDP lists the AF_XDP sockets with their binding, rings, umem and
// statistics. The caller frees the slice.
pub fn socketDiagXDP(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) SockDiagError![]XDPDiagInfoResp {
    return socketDiagXDPShow(sock, xdp_info_show, allocator);
}

// socketDiagXDPShow lists the AF_XDP sockets with the attributes selected by
// the XDP_SHOW_* flags in `show`. The caller frees the slice.
pub fn socketDiagXDPShow(sock: *nl.NetlinkSocket, show: u32, allocator: std.mem.Allocator) SockDiagError![]XDPDiagInfoResp {
    var req = nl.NetlinkRequest.init(SOCK_DIAG_BY_FAMILY, nl.NLM_F_DUMP);
    buildXDPDiagRequest(&req, &.{ .show = show });
    return dump(XDPDiagInfoResp, sock, &req, allocator, parseXDPDiagMsg);
}

// socketXDPGetInfo returns the AF_XDP socket with the given inode number
// and/or socket cookie. An inode of 0 matches any inode; a cookie of 0 or
// SOCK_ANY_COOKIE matches any cookie.
pub fn socketXDPGetInfo(sock: *nl.NetlinkSocket, ino: u32, cookie: u64) SockDiagError!XDPDiagInfoResp {
    // The kernel does not filter AF_XDP sockets: all of them are dumped and
    // the match is picked here.
    const allocator = std.heap.page_allocator;
    const all = try socketDiagXDP(sock, allocator);
    defer allocator.free(all);
    return selectXDPSocket(all, ino, cookie);
}

// The entry of `all` socketXDPGetInfo returns for the given inode and cookie.
pub fn selectXDPSocket(all: []const XDPDiagInfoResp, ino: u32, cookie: u64) error{ NotFound, MultipleMatches }!XDPDiagInfoResp {
    const check_cookie = cookie != SOCK_ANY_COOKIE and cookie != 0;
    var found: ?XDPDiagInfoResp = null;
    for (all) |xsk| {
        if (ino != 0 and xsk.xdp_diag_msg.ino != ino) continue;
        if (check_cookie and xsk.xdp_diag_msg.cookie64() != cookie) continue;
        if (found != null) return error.MultipleMatches;
        found = xsk;
    }
    return found orelse error.NotFound;
}

fn freeMsgs(allocator: std.mem.Allocator, msgs: [][]u8) void {
    for (msgs) |item| allocator.free(item);
    allocator.free(msgs);
}

// Run a dump and decode each message with `parse`; messages it rejects are
// skipped.
fn dump(
    comptime T: type,
    sock: *nl.NetlinkSocket,
    req: *nl.NetlinkRequest,
    allocator: std.mem.Allocator,
    comptime parse: fn ([]const u8) ?T,
) SockDiagError![]T {
    const msgs = try req.executeAlloc(sock, allocator);
    defer freeMsgs(allocator, msgs);

    var list: std.ArrayList(T) = .empty;
    errdefer list.deinit(allocator);
    for (msgs) |data| {
        const item = parse(data) orelse continue;
        try list.append(allocator, item);
    }
    return try list.toOwnedSlice(allocator);
}

// --- Decoding ----------------------------------------------------------------

fn joinCookie(cookie: [2]u32) u64 {
    return @as(u64, cookie[0]) | (@as(u64, cookie[1]) << 32);
}

// Decode the leading fields of the extern struct `T` that `data` holds
// completely. The remaining fields are zero.
fn readPrefix(comptime T: type, data: []const u8) T {
    var whole: usize = 0;
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, info.field_types) |name, FieldType| {
        const end = @offsetOf(T, name) + @sizeOf(FieldType);
        if (end <= data.len) whole = end;
    }
    var val = std.mem.zeroes(T);
    @memcpy(std.mem.asBytes(&val)[0..whole], data[0..whole]);
    return val;
}

// Decode `T` from `data`, which may be longer; null when it is shorter.
fn readWhole(comptime T: type, data: []const u8) ?T {
    if (data.len < @sizeOf(T)) return null;
    return nl.bytesAsValue(T, data);
}

// Decode a tcp_info structure (INET_DIAG_INFO, or the TCP_INFO socket
// option). Input shorter than the structure, as older kernels send, yields
// the fields it holds completely and zero for the rest; bytes beyond the
// structure are ignored.
pub fn parseTCPInfo(data: []const u8) TCPInfo {
    return readPrefix(TCPInfo, data);
}

// Decode a tcp_bbr_info structure (INET_DIAG_BBRINFO). Returns null for
// input too short to hold it.
pub fn parseTCPBBRInfo(data: []const u8) ?TCPBBRInfo {
    const wire = readWhole(TcpBbrInfoWire, data) orelse return null;
    return .{
        .bw = @as(u64, wire.bw_lo) | (@as(u64, wire.bw_hi) << 32),
        .min_rtt = wire.min_rtt,
        .pacing_gain = wire.pacing_gain,
        .cwnd_gain = wire.cwnd_gain,
    };
}

// Decode an inet_diag_meminfo structure (INET_DIAG_MEMINFO). Returns null
// for input too short to hold it.
pub fn parseMemInfo(data: []const u8) ?MemInfo {
    return readWhole(MemInfo, data);
}

// Decode an SK_MEMINFO_* array. Entries beyond the input are zero.
pub fn parseSkMemInfo(data: []const u8) SkMemInfo {
    return readPrefix(SkMemInfo, data);
}

fn parseSockopt(data: []const u8) ?InetDiagSockopt {
    if (data.len < 2) return null;
    const b0 = data[0];
    const b1 = data[1];
    const le = native_endian == .little;
    return .{
        .recverr = b0 & (if (le) 0x01 else 0x80) != 0,
        .is_icsk = b0 & (if (le) 0x02 else 0x40) != 0,
        .freebind = b0 & (if (le) 0x04 else 0x20) != 0,
        .hdrincl = b0 & (if (le) 0x08 else 0x10) != 0,
        .mc_loop = b0 & (if (le) 0x10 else 0x08) != 0,
        .transparent = b0 & (if (le) 0x20 else 0x04) != 0,
        .mc_all = b0 & (if (le) 0x40 else 0x02) != 0,
        .nodefrag = b0 & (if (le) 0x80 else 0x01) != 0,
        .bind_address_no_port = b1 & (if (le) 0x01 else 0x80) != 0,
        .recverr_rfc4884 = b1 & (if (le) 0x02 else 0x40) != 0,
        .defer_connect = b1 & (if (le) 0x04 else 0x20) != 0,
    };
}

fn sockIdAddressOf(family: u8, raw: [16]u8) nl.Address {
    if (family == AF_INET6) return .{ .v6 = raw };
    return .{ .v4 = raw[0..4].* };
}

// Decode the inet_diag_msg at the start of a SOCK_DIAG_BY_FAMILY reply about
// an inet socket. Returns null for a message too short to hold it.
pub fn parseSocketMsg(data: []const u8) ?Socket {
    const msg = readWhole(InetDiagMsg, data) orelse return null;
    return .{
        .family = msg.family,
        .state = msg.state,
        .timer = msg.timer,
        .retrans = msg.retrans,
        .id = .{
            .source_port = std.mem.readInt(u16, &msg.id.sport, .big),
            .destination_port = std.mem.readInt(u16, &msg.id.dport, .big),
            .source = sockIdAddressOf(msg.family, msg.id.src),
            .destination = sockIdAddressOf(msg.family, msg.id.dst),
            .interface = msg.id.if_,
            .cookie = msg.id.cookie,
        },
        .expires = msg.expires,
        .rqueue = msg.rqueue,
        .wqueue = msg.wqueue,
        .uid = msg.uid,
        .inode = msg.inode,
    };
}

// Decode a SOCK_DIAG_BY_FAMILY reply about an inet socket: the inet_diag_msg
// and its attributes. Returns null for a message too short to hold the
// header. An attribute too short for its type is left unset.
pub fn parseInetDiagMsg(data: []const u8) ?InetDiagInfoResp {
    var info = InetDiagInfoResp{ .inet_diag_msg = parseSocketMsg(data) orelse return null };

    var iter = nl.parseAttrs(data[@sizeOf(InetDiagMsg)..]);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            INET_DIAG_MEMINFO => info.memory = parseMemInfo(d),
            INET_DIAG_INFO => {
                info.tcp_info = parseTCPInfo(d);
                info.tcp_info_len = @intCast(@min(d.len, @sizeOf(TCPInfo)));
            },
            INET_DIAG_VEGASINFO => info.tcp_vegas_info = readWhole(TCPVegasInfo, d),
            INET_DIAG_DCTCPINFO => info.tcp_dctcp_info = readWhole(TCPDCTCPInfo, d),
            INET_DIAG_BBRINFO => info.tcp_bbr_info = parseTCPBBRInfo(d),
            INET_DIAG_CONG => {
                const end = std.mem.indexOfScalar(u8, d, 0) orelse d.len;
                const n = @min(end, TCP_CA_NAME_MAX);
                info.cong = @splat(0);
                @memcpy(info.cong[0..n], d[0..n]);
                info.cong_len = @intCast(n);
            },
            INET_DIAG_TOS => {
                if (d.len >= 1) info.tos = d[0];
            },
            INET_DIAG_TCLASS => {
                if (d.len >= 1) info.tclass = d[0];
            },
            INET_DIAG_SKMEMINFO => info.sk_mem_info = parseSkMemInfo(d),
            INET_DIAG_SHUTDOWN => {
                if (d.len >= 1) info.shutdown = d[0];
            },
            INET_DIAG_PROTOCOL => {
                if (d.len >= 1) info.protocol = d[0];
            },
            INET_DIAG_SKV6ONLY => {
                if (d.len >= 1) info.v6only = d[0] != 0;
            },
            INET_DIAG_MARK => {
                if (d.len >= 4) info.mark = nl.readUint32(d);
            },
            INET_DIAG_CLASS_ID => {
                if (d.len >= 4) info.class_id = nl.readUint32(d);
            },
            INET_DIAG_CGROUP_ID => {
                if (d.len >= 8) info.cgroup_id = std.mem.readInt(u64, d[0..8], native_endian);
            },
            INET_DIAG_SOCKOPT => info.sockopt = parseSockopt(d),
            else => {},
        }
    }
    return info;
}

// Decode the unix_diag_msg at the start of a SOCK_DIAG_BY_FAMILY reply about
// a unix socket. Returns null for a message too short to hold it and for a
// message about a socket of another family.
pub fn parseUnixSocketMsg(data: []const u8) ?UnixSocket {
    const msg = readWhole(UnixDiagMsg, data) orelse return null;
    if (msg.family != AF_UNIX) return null;
    return .{
        .family = msg.family,
        .type_ = msg.type_,
        .state = msg.state,
        .inode = msg.ino,
        .cookie = msg.cookie,
    };
}

// Decode a SOCK_DIAG_BY_FAMILY reply about a unix socket: the unix_diag_msg
// and its attributes. Returns null where parseUnixSocketMsg does. An
// attribute too short for its type is left unset.
pub fn parseUnixDiagMsg(data: []const u8) ?UnixDiagInfoResp {
    var info = UnixDiagInfoResp{ .diag_msg = parseUnixSocketMsg(data) orelse return null };

    var iter = nl.parseAttrs(data[@sizeOf(UnixDiagMsg)..]);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            UNIX_DIAG_NAME => {
                var name = d[0..@min(d.len, UNIX_PATH_MAX)];
                // A path name is sent with its terminating NUL.
                if (name.len > 0 and name[0] != 0) {
                    name = name[0 .. std.mem.indexOfScalar(u8, name, 0) orelse name.len];
                }
                info.name = @splat(0);
                @memcpy(info.name[0..name.len], name);
                info.name_len = @intCast(name.len);
                info.has_name = true;
            },
            UNIX_DIAG_VFS => info.vfs = readWhole(UnixDiagVfs, d),
            UNIX_DIAG_PEER => {
                if (d.len >= 4) info.peer = nl.readUint32(d);
            },
            UNIX_DIAG_ICONS => {
                const total = d.len / 4;
                const kept = @min(total, max_unix_icons);
                for (0..kept) |i| info.icons[i] = nl.readUint32(d[i * 4 ..]);
                info.icons_len = @intCast(kept);
                info.icons_total = @intCast(total);
                info.has_icons = true;
            },
            UNIX_DIAG_RQLEN => info.queue = readWhole(QueueInfo, d),
            UNIX_DIAG_MEMINFO => info.mem_info = parseSkMemInfo(d),
            UNIX_DIAG_SHUTDOWN => {
                if (d.len >= 1) info.shutdown = d[0];
            },
            UNIX_DIAG_UID => {
                if (d.len >= 4) info.uid = nl.readUint32(d);
            },
            else => {},
        }
    }
    return info;
}

// Decode the xdp_diag_msg at the start of a SOCK_DIAG_BY_FAMILY reply about
// an AF_XDP socket. Returns null for a message too short to hold it.
pub fn parseXDPSocketMsg(data: []const u8) ?XDPSocket {
    const msg = readWhole(XdpDiagMsg, data) orelse return null;
    return .{
        .family = msg.family,
        .type_ = msg.type_,
        .ino = msg.ino,
        .cookie = msg.cookie,
    };
}

// Decode a SOCK_DIAG_BY_FAMILY reply about an AF_XDP socket: the
// xdp_diag_msg and its attributes. Returns null for a message too short to
// hold the header. An attribute too short for its type is left unset.
pub fn parseXDPDiagMsg(data: []const u8) ?XDPDiagInfoResp {
    var resp = XDPDiagInfoResp{ .xdp_diag_msg = parseXDPSocketMsg(data) orelse return null };
    const info = &resp.xdp_info;

    var iter = nl.parseAttrs(data[@sizeOf(XdpDiagMsg)..]);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            XDP_DIAG_INFO => {
                if (d.len >= 8) {
                    info.ifindex = nl.readUint32(d);
                    info.queue_id = nl.readUint32(d[4..]);
                }
            },
            XDP_DIAG_UID => {
                if (d.len >= 4) info.uid = nl.readUint32(d);
            },
            XDP_DIAG_RX_RING => {
                if (d.len >= 4) info.rx_ring_entries = nl.readUint32(d);
            },
            XDP_DIAG_TX_RING => {
                if (d.len >= 4) info.tx_ring_entries = nl.readUint32(d);
            },
            XDP_DIAG_UMEM_FILL_RING => {
                if (d.len >= 4) info.umem_fill_ring_entries = nl.readUint32(d);
            },
            XDP_DIAG_UMEM_COMPLETION_RING => {
                if (d.len >= 4) info.umem_completion_ring_entries = nl.readUint32(d);
            },
            XDP_DIAG_UMEM => info.umem = readWhole(XDPDiagUmem, d),
            XDP_DIAG_STATS => info.stats = readWhole(XDPDiagStats, d),
            XDP_DIAG_MEMINFO => info.mem_info = parseSkMemInfo(d),
            else => {},
        }
    }
    return resp;
}
