const std = @import("std");
const nl = @import("nl.zig");

// LinkOperState represents the RFC2863 state of an interface.
pub const LinkOperState = enum(u8) {
    unknown = 0,
    not_present = 1,
    down = 2,
    lower_layer_down = 3,
    testing = 4,
    dormant = 5,
    up = 6,

    pub fn toString(self: LinkOperState) []const u8 {
        return switch (self) {
            .unknown => "unknown",
            .not_present => "not-present",
            .down => "down",
            .lower_layer_down => "lower-layer-down",
            .testing => "testing",
            .dormant => "dormant",
            .up => "up",
        };
    }
};

// Scope is an enum representing a route scope.
pub const Scope = enum(u8) {
    universe = nl.RT_SCOPE_UNIVERSE,
    site = nl.RT_SCOPE_SITE,
    link = nl.RT_SCOPE_LINK,
    host = nl.RT_SCOPE_HOST,
    nowhere = nl.RT_SCOPE_NOWHERE,
    // Any other value is a user-defined scope (`ip route add ... scope 100`).
    _,

    pub fn toString(self: Scope) []const u8 {
        return switch (self) {
            .universe => "universe",
            .site => "site",
            .link => "link",
            .host => "host",
            .nowhere => "nowhere",
            _ => "user-defined",
        };
    }
};

// RouteProtocol describes what originated the route.
pub const RouteProtocol = enum(u8) {
    unspec = nl.RTPROT_UNSPEC,
    redirect = nl.RTPROT_REDIRECT,
    kernel = nl.RTPROT_KERNEL,
    boot = nl.RTPROT_BOOT,
    static_ = nl.RTPROT_STATIC,
    _,
};

// LinkStatistics64 matches the kernel's rtnl_link_stats64.
pub const LinkStatistics64 = extern struct {
    rx_packets: u64 = 0,
    tx_packets: u64 = 0,
    rx_bytes: u64 = 0,
    tx_bytes: u64 = 0,
    rx_errors: u64 = 0,
    tx_errors: u64 = 0,
    rx_dropped: u64 = 0,
    tx_dropped: u64 = 0,
    multicast: u64 = 0,
    collisions: u64 = 0,
    rx_length_errors: u64 = 0,
    rx_over_errors: u64 = 0,
    rx_crc_errors: u64 = 0,
    rx_frame_errors: u64 = 0,
    rx_fifo_errors: u64 = 0,
    rx_missed_errors: u64 = 0,
    tx_aborted_errors: u64 = 0,
    tx_carrier_errors: u64 = 0,
    tx_fifo_errors: u64 = 0,
    tx_heartbeat_errors: u64 = 0,
    tx_window_errors: u64 = 0,
    rx_compressed: u64 = 0,
    tx_compressed: u64 = 0,
};

pub const LinkStatistics = LinkStatistics64;

// LinkAttrs represents data shared by most link types.
pub const LinkAttrs = struct {
    index: i32 = 0,
    mtu: u32 = 0,
    tx_qlen: i32 = -1,
    name: [16]u8 = @splat(0),
    name_len: u8 = 0,
    // Set by setName when the name did not fit. Requests built from such
    // attributes fail with error.NameTooLong.
    name_truncated: bool = false,
    hardware_addr: ?[6]u8 = null,
    flags: u32 = 0,
    raw_flags: u32 = 0,
    parent_index: i32 = 0,
    master_index: i32 = 0,
    oper_state: LinkOperState = .unknown,
    statistics: ?LinkStatistics = null,
    group: u32 = 0,
    num_tx_queues: u32 = 0,
    num_rx_queues: u32 = 0,
    gso_max_segs: u32 = 0,
    gso_max_size: u32 = 0,
    gro_max_size: u32 = 0,
    net_ns_id: i32 = -1,
    promisc: u32 = 0,
    allmulti: u32 = 0,
    alias: [256]u8 = @splat(0),
    alias_len: u8 = 0,
    link_type: LinkType = .device,
    encap_type: [32]u8 = @splat(0),
    encap_type_len: u8 = 0,
    // Generic IFLA_HEADROOM / IFLA_TAILROOM (query-only).
    headroom: u16 = 0,
    tailroom: u16 = 0,
    // 1 when the interface accepts multicast (IFF_MULTICAST), query-only.
    multi: u32 = 0,
    // Segmentation offload limits. The TSO pair is query-only.
    tso_max_segs: u32 = 0,
    tso_max_size: u32 = 0,
    gso_ipv4_max_size: u32 = 0,
    gro_ipv4_max_size: u32 = 0,
    // Permanent hardware address (query-only).
    perm_hardware_addr: ?[6]u8 = null,
    // Name of the parent device and of its bus, for example "0000:00:03.0"
    // and "pci" (query-only).
    parent_dev: [48]u8 = @splat(0),
    parent_dev_len: u8 = 0,
    parent_dev_bus: [16]u8 = @splat(0),
    parent_dev_bus_len: u8 = 0,
    // Identifier of the switch the port belongs to (query-only).
    phys_switch_id: [32]u8 = @splat(0),
    phys_switch_id_len: u8 = 0,
    // Alternative names (query-only). Names beyond max_alt_names are dropped.
    alt_names: [max_alt_names][alt_name_size]u8 = @splat(@splat(0)),
    alt_name_lens: [max_alt_names]u8 = @splat(0),
    alt_names_len: u8 = 0,
    // Number of SR-IOV virtual functions. Only reported when the request
    // carries RTEXT_FILTER_VF, as link.linkVfList does.
    num_vf: u32 = 0,
    // Network namespace to create the link in.
    namespace: ?LinkNamespace = null,
    // The kernel's kind name (IFLA_INFO_KIND), for example "ip6gre". A
    // .generic link is created with this kind; see setKind.
    kind: [16]u8 = @splat(0),
    kind_len: u8 = 0,
    // Kind of the master this link is enslaved to (IFLA_INFO_SLAVE_KIND),
    // for example "bond", "bridge" or "vrf"; empty when not a slave.
    slave_kind: [16]u8 = @splat(0),
    slave_kind_len: u8 = 0,
    // Bonding state of a link enslaved to a bond (query-only).
    bond_slave: ?BondSlave = null,
    // Routing table of the VRF the link is enslaved to (query-only).
    vrf_slave_table: ?u32 = null,

    // XDP program state; null when the kernel reports none.
    xdp: ?LinkXdp = null,

    // VLAN-specific (used when link_type == .vlan).
    vlan_id: u16 = 0,
    vlan_proto: u16 = 0,
    vlan_flags: u32 = 0,
    vlan_flags_mask: u32 = 0,
    // Priority maps: ingress maps a VLAN priority (0-7) to a packet
    // priority, egress the other way round. Use setVlanIngressQos and
    // setVlanEgressQos.
    vlan_ingress_qos: [max_vlan_qos]VlanQosMapping = @splat(.{}),
    vlan_ingress_qos_len: u8 = 0,
    vlan_egress_qos: [max_vlan_qos]VlanQosMapping = @splat(.{}),
    vlan_egress_qos_len: u8 = 0,

    // Bridge-specific (used when link_type == .bridge). null leaves the
    // kernel default alone. Times are in centiseconds (USER_HZ ticks).
    bridge_forward_delay: ?u32 = null,
    bridge_hello_time: ?u32 = null,
    bridge_max_age: ?u32 = null,
    bridge_ageing_time: ?u32 = null,
    bridge_stp_state: ?u32 = null,
    bridge_priority: ?u16 = null,
    bridge_vlan_filtering: ?bool = null,
    // Ethertype of the filtered VLAN tag, host byte order.
    bridge_vlan_protocol: ?u16 = null,
    bridge_group_fwd_mask: ?u16 = null,
    bridge_vlan_default_pvid: ?u16 = null,
    bridge_vlan_stats_enabled: ?bool = null,
    bridge_mcast_router: ?u8 = null,
    bridge_mcast_snooping: ?bool = null,
    bridge_mcast_query_use_ifaddr: ?bool = null,
    bridge_mcast_querier: ?bool = null,
    bridge_mcast_hash_max: ?u32 = null,
    bridge_mcast_last_member_cnt: ?u32 = null,
    bridge_mcast_startup_query_cnt: ?u32 = null,
    bridge_mcast_last_member_intvl: ?u64 = null,
    bridge_mcast_membership_intvl: ?u64 = null,
    bridge_mcast_querier_intvl: ?u64 = null,
    bridge_mcast_query_intvl: ?u64 = null,
    bridge_mcast_query_response_intvl: ?u64 = null,
    bridge_mcast_startup_query_intvl: ?u64 = null,
    bridge_mcast_stats_enabled: ?bool = null,
    bridge_mcast_igmp_version: ?u8 = null,
    bridge_mcast_mld_version: ?u8 = null,
    bridge_nf_call_iptables: ?bool = null,
    bridge_nf_call_ip6tables: ?bool = null,
    bridge_nf_call_arptables: ?bool = null,

    // Bond-specific (used when link_type == .bond). null leaves the kernel
    // default alone. Slaves are named by interface index.
    bond_mode: ?BondMode = null,
    bond_active_slave: ?u32 = null,
    bond_miimon: ?u32 = null,
    bond_up_delay: ?u32 = null,
    bond_down_delay: ?u32 = null,
    bond_use_carrier: ?u8 = null,
    bond_arp_interval: ?u32 = null,
    // IPv4 ARP monitoring targets; use setBondArpIpTargets.
    bond_arp_ip_targets: [max_bond_arp_targets][4]u8 = @splat(@splat(0)),
    bond_arp_ip_targets_len: u8 = 0,
    bond_arp_validate: ?BondArpValidate = null,
    bond_arp_all_targets: ?BondArpAllTargets = null,
    bond_primary: ?u32 = null,
    bond_primary_reselect: ?BondPrimaryReselect = null,
    bond_fail_over_mac: ?BondFailOverMac = null,
    bond_xmit_hash_policy: ?BondXmitHashPolicy = null,
    bond_resend_igmp: ?u32 = null,
    bond_num_peer_notif: ?u8 = null,
    bond_all_slaves_active: ?u8 = null,
    bond_min_links: ?u32 = null,
    bond_lp_interval: ?u32 = null,
    bond_packets_per_slave: ?u32 = null,
    bond_lacp_rate: ?BondLacpRate = null,
    bond_ad_select: ?BondAdSelect = null,
    bond_ad_actor_sys_prio: ?u16 = null,
    bond_ad_user_port_key: ?u16 = null,
    bond_ad_actor_system: ?[6]u8 = null,
    bond_tlb_dynamic_lb: ?u8 = null,
    bond_peer_notif_delay: ?u32 = null,
    bond_ad_lacp_active: ?u8 = null,
    bond_missed_max: ?u8 = null,
    // 802.3ad aggregation state (query-only).
    bond_ad_info: ?BondAdInfo = null,

    // MACVLAN / MACVTAP-specific.
    macvlan_mode: MacvlanMode = .default,
    // MACVLAN_FLAG_* bits; null leaves the kernel default alone.
    macvlan_flags: ?u16 = null,
    // Length of the broadcast queue; 0 leaves the kernel default alone.
    macvlan_bc_queue_len: u32 = 0,
    // Query-only: the queue length in effect.
    macvlan_bc_queue_len_used: u32 = 0,
    // Allowed source addresses of a link in source mode; use
    // setMacvlanMacAddrs. macvlan_mac_addr_count is what the kernel reports
    // and may exceed the number of addresses held here.
    macvlan_mac_addrs: [max_macvlan_mac_addrs][6]u8 = @splat(@splat(0)),
    macvlan_mac_addrs_len: u8 = 0,
    macvlan_mac_addr_count: u32 = 0,

    // IPVLAN / IPVTAP-specific. null leaves the kernel default (L3, bridge).
    ipvlan_mode: ?IpvlanMode = null,
    ipvlan_flag: ?IpvlanFlag = null,

    // VRF-specific: the routing table the VRF device is bound to.
    vrf_table: u32 = 0,

    // Geneve-specific. A zero number is not sent; null leaves the kernel
    // default alone.
    geneve_id: u32 = 0,
    geneve_remote: ?nl.Address = null,
    geneve_ttl: u8 = 0,
    geneve_tos: u8 = 0,
    // UDP destination port, host byte order.
    geneve_port: u16 = 0,
    geneve_udp_csum: ?bool = null,
    geneve_udp6_zero_csum_tx: ?bool = null,
    geneve_udp6_zero_csum_rx: ?bool = null,
    // Collect-metadata mode; the id is not sent when set.
    geneve_flow_based: bool = false,
    geneve_inner_proto_inherit: bool = false,
    geneve_df: ?GeneveDf = null,
    // UDP source port range, host byte order; sent when either is non-zero.
    geneve_port_low: u16 = 0,
    geneve_port_high: u16 = 0,

    // IP tunnel attributes shared by .iptun (ipip), .sit and .ip6tnl. Ports
    // and flowinfo are in host byte order. A zero number is not sent unless
    // noted; null leaves the kernel default alone.
    iptun_link: u32 = 0,
    iptun_local: ?nl.Address = null,
    iptun_remote: ?nl.Address = null,
    iptun_ttl: u8 = 0,
    iptun_tos: u8 = 0,
    // Path MTU discovery (ipip and sit); the kernel default is on.
    iptun_pmtudisc: ?u8 = null,
    // Encapsulated protocol; 0 accepts any the tunnel type supports.
    iptun_proto: ?u8 = null,
    iptun_encap_type: u16 = 0,
    iptun_encap_flags: u16 = 0,
    iptun_encap_sport: u16 = 0,
    iptun_encap_dport: u16 = 0,
    // Collect-metadata mode (ipip and ip6tnl); no other tunnel attribute is
    // sent when set.
    iptun_flow_based: bool = false,
    // ip6tnl only: IP6_TNL_F_* flags, traffic class and flow label, and the
    // encapsulation limit.
    iptun_flags: u32 = 0,
    iptun_flowinfo: u32 = 0,
    iptun_encap_limit: ?u8 = null,

    // VTI-specific. An IPv6 local or remote address selects the vti6 kind.
    // Keys are in host byte order.
    vti_link: u32 = 0,
    vti_ikey: u32 = 0,
    vti_okey: u32 = 0,
    vti_local: ?nl.Address = null,
    vti_remote: ?nl.Address = null,

    // GTP-specific. The two UDP sockets (GTPv0 and GTPv1-U) belong to the
    // caller and must stay open while the device exists.
    gtp_fd0: ?i32 = null,
    gtp_fd1: ?i32 = null,
    gtp_role: u32 = 0,
    // Size of the PDP context hash table; 0 selects 131072 on creation.
    gtp_pdp_hashsize: u32 = 0,

    // XFRM interface: the interface id that selects the policies and states.
    // The underlying device is parent_index.
    xfrm_if_id: u32 = 0,

    // IPoIB-specific.
    ipoib_pkey: u16 = 0,
    ipoib_mode: IpoibMode = .datagram,
    ipoib_umcast: u16 = 0,

    // Bare UDP-specific. Port and ethertype are in host byte order.
    bareudp_port: u16 = 0,
    bareudp_ethertype: u16 = 0,
    bareudp_srcport_min: u16 = 0,
    bareudp_multiproto: bool = false,

    // HSR / PRP-specific. Slaves are named by interface index.
    hsr_slave1: u32 = 0,
    hsr_slave2: u32 = 0,
    hsr_interlink: u32 = 0,
    // Last byte of the supervision frame multicast address.
    hsr_multicast_spec: ?u8 = null,
    hsr_version: ?u8 = null,
    hsr_protocol: ?HsrProtocol = null,
    // Query-only.
    hsr_supervision_addr: ?[6]u8 = null,
    hsr_seq_nr: u16 = 0,

    // CAN controller state (query-only); null for other link types.
    can: ?CanInfo = null,

    // GRE-specific (used for gretap/gretun). An IPv6 local or remote address
    // selects the ip6gretap/ip6gre kernel kinds. Keys, flags, ports and
    // flowinfo are in host byte order.
    gre_local: ?nl.Address = null,
    gre_remote: ?nl.Address = null,
    gre_ikey: u32 = 0,
    gre_okey: u32 = 0,
    gre_iflags: u16 = 0,
    gre_oflags: u16 = 0,
    // Index of the underlying device (IFLA_GRE_LINK).
    gre_link: u32 = 0,
    gre_ttl: u8 = 0,
    gre_tos: u8 = 0,
    // Path MTU discovery. Always sent: the default of 0 turns it off, while
    // the kernel would turn it on for a tunnel created without the attribute.
    gre_pmtudisc: u8 = 0,
    gre_encap_type: u16 = 0,
    gre_encap_flags: u16 = 0,
    gre_encap_sport: u16 = 0,
    gre_encap_dport: u16 = 0,
    // Collect-metadata mode; no other GRE attribute is sent when set.
    gre_flow_based: bool = false,
    // null = attribute not sent, so an existing value is left alone. The
    // kernel only accepts true with path MTU discovery disabled.
    gre_ignore_df: ?bool = null,
    // ip6gre/ip6gretap only: traffic class and flow label (IFLA_GRE_FLOWINFO)
    // and IP6_TNL_F_* flags (IFLA_GRE_FLAGS). The kernel reports its internal
    // capability bits too, so tnl_flags may read back with extra bits.
    gre_flowinfo: u32 = 0,
    gre_tnl_flags: u32 = 0,
    // ERSPAN-specific (link_type == .erspan, which also uses the GRE fields;
    // the kernel wants GRE_SEQ and a key in gre_oflags). Version 1 carries an
    // index, version 2 a direction and a hardware id. null is not sent.
    gre_erspan_ver: ?u8 = null,
    gre_erspan_index: ?u32 = null,
    gre_erspan_dir: ?u8 = null,
    gre_erspan_hwid: ?u16 = null,

    // netkit-specific (used when link_type == .netkit).
    netkit_mode: NetkitMode = .l3,
    netkit_policy: NetkitPolicy = .forward,
    netkit_peer_policy: NetkitPolicy = .forward,
    netkit_scrub: NetkitScrub = .default,
    netkit_peer_scrub: NetkitScrub = .default,
    netkit_headroom: u16 = 0,
    netkit_tailroom: u16 = 0,
    // Query-only: whether this is the primary device of the pair.
    netkit_primary: bool = false,
    // Peer device settings applied on creation (veth and netkit).
    peer: ?PeerAttrs = null,

    // TUN/TAP-specific (used when link_type == .tuntap).
    tuntap_mode: TuntapMode = .tun,
    // TUNSETIFF flags without the mode bit; 0 selects the defaults.
    tuntap_flags: u16 = 0,
    // Number of queues; 0 creates a single-queue device.
    tuntap_queues: u16 = 0,
    tuntap_owner: ?u32 = null,
    tuntap_group: ?u32 = null,
    tuntap_non_persist: bool = false,
    // Query-only: queues that are attached but disabled.
    tuntap_disabled_queues: u32 = 0,

    // VXLAN-specific. A zero number is not sent unless noted; null leaves
    // the kernel default alone.
    vxlan_id: u32 = 0,
    vxlan_vni_filter: ?bool = null,
    // Index of the underlying device (IFLA_VXLAN_LINK).
    vxlan_link: u32 = 0,
    // Source address and remote or multicast group; the address family
    // selects the IPv4 or IPv6 attribute.
    vxlan_local: ?nl.Address = null,
    vxlan_group: ?nl.Address = null,
    vxlan_ttl: u8 = 0,
    vxlan_tos: u8 = 0,
    vxlan_learning: ?bool = null,
    vxlan_proxy: ?bool = null,
    vxlan_rsc: ?bool = null,
    vxlan_l2miss: ?bool = null,
    vxlan_l3miss: ?bool = null,
    vxlan_udp_csum: ?bool = null,
    vxlan_udp6_zero_csum_tx: ?bool = null,
    vxlan_udp6_zero_csum_rx: ?bool = null,
    // Group Based Policy extension.
    vxlan_gbp: bool = false,
    // Collect-metadata mode; the id is not sent when set.
    vxlan_flow_based: bool = false,
    // FDB entry lifetime in seconds; the kernel reads 0 as its default.
    vxlan_ageing: ?u32 = null,
    // Maximum number of FDB entries.
    vxlan_limit: u32 = 0,
    // UDP destination port and source port range, host byte order. The range
    // is sent when either end is non-zero.
    vxlan_port: u16 = 0,
    vxlan_port_low: u16 = 0,
    vxlan_port_high: u16 = 0,

    // Administratively up (`ip link set up`).
    pub fn isUp(self: *const LinkAttrs) bool {
        return self.raw_flags & nl.IFF_UP != 0;
    }

    // The physical layer is up: the cable is plugged in and the link partner
    // is there. Independent of `isUp` only in principle; a link that is
    // administratively down reports no carrier.
    pub fn hasCarrier(self: *const LinkAttrs) bool {
        return self.raw_flags & nl.IFF_LOWER_UP != 0;
    }

    pub fn getName(self: *const LinkAttrs) []const u8 {
        return self.name[0..self.name_len];
    }

    // Keeps at most IFNAMSIZ-1 bytes of `name`; a longer one also sets
    // name_truncated, which makes linkAdd and linkModify fail.
    pub fn setName(self: *LinkAttrs, name: []const u8) void {
        const len = @min(name.len, self.name.len - 1);
        @memcpy(self.name[0..len], name[0..len]);
        self.name[len] = 0;
        self.name_len = @intCast(len);
        self.name_truncated = len < name.len;
    }

    // Like setName, but fails instead of truncating a name the kernel cannot
    // hold (more than IFNAMSIZ-1 bytes).
    pub fn setNameChecked(self: *LinkAttrs, name: []const u8) error{NameTooLong}!void {
        if (name.len >= self.name.len) return error.NameTooLong;
        self.setName(name);
    }

    pub fn getAlias(self: *const LinkAttrs) []const u8 {
        return self.alias[0..self.alias_len];
    }

    pub fn setAlias(self: *LinkAttrs, alias: []const u8) error{NameTooLong}!void {
        if (alias.len >= self.alias.len) return error.NameTooLong;
        @memcpy(self.alias[0..alias.len], alias);
        self.alias[alias.len] = 0;
        self.alias_len = @intCast(alias.len);
    }

    pub fn getEncapType(self: *const LinkAttrs) []const u8 {
        return self.encap_type[0..self.encap_type_len];
    }

    pub fn getKind(self: *const LinkAttrs) []const u8 {
        return self.kind[0..self.kind_len];
    }

    // Name the kernel kind of a .generic link, for example "vcan" or "nlmon".
    pub fn setKind(self: *LinkAttrs, kind: []const u8) error{NameTooLong}!void {
        if (kind.len >= self.kind.len) return error.NameTooLong;
        @memcpy(self.kind[0..kind.len], kind);
        self.kind[kind.len] = 0;
        self.kind_len = @intCast(kind.len);
    }

    pub fn getSlaveKind(self: *const LinkAttrs) []const u8 {
        return self.slave_kind[0..self.slave_kind_len];
    }

    pub fn getParentDev(self: *const LinkAttrs) []const u8 {
        return self.parent_dev[0..self.parent_dev_len];
    }

    pub fn getParentDevBus(self: *const LinkAttrs) []const u8 {
        return self.parent_dev_bus[0..self.parent_dev_bus_len];
    }

    pub fn getPhysSwitchId(self: *const LinkAttrs) []const u8 {
        return self.phys_switch_id[0..self.phys_switch_id_len];
    }

    // The i-th alternative name; i must be below alt_names_len.
    pub fn getAltName(self: *const LinkAttrs, i: usize) []const u8 {
        return self.alt_names[i][0..self.alt_name_lens[i]];
    }

    pub fn hasAltName(self: *const LinkAttrs, name: []const u8) bool {
        for (0..self.alt_names_len) |i| {
            if (std.mem.eql(u8, self.getAltName(i), name)) return true;
        }
        return false;
    }

    pub fn getVlanIngressQos(self: *const LinkAttrs) []const VlanQosMapping {
        return self.vlan_ingress_qos[0..self.vlan_ingress_qos_len];
    }

    pub fn setVlanIngressQos(self: *LinkAttrs, map: []const VlanQosMapping) error{TooManyEntries}!void {
        if (map.len > max_vlan_qos) return error.TooManyEntries;
        @memcpy(self.vlan_ingress_qos[0..map.len], map);
        self.vlan_ingress_qos_len = @intCast(map.len);
    }

    pub fn getVlanEgressQos(self: *const LinkAttrs) []const VlanQosMapping {
        return self.vlan_egress_qos[0..self.vlan_egress_qos_len];
    }

    pub fn setVlanEgressQos(self: *LinkAttrs, map: []const VlanQosMapping) error{TooManyEntries}!void {
        if (map.len > max_vlan_qos) return error.TooManyEntries;
        @memcpy(self.vlan_egress_qos[0..map.len], map);
        self.vlan_egress_qos_len = @intCast(map.len);
    }

    pub fn getBondArpIpTargets(self: *const LinkAttrs) []const [4]u8 {
        return self.bond_arp_ip_targets[0..self.bond_arp_ip_targets_len];
    }

    pub fn setBondArpIpTargets(self: *LinkAttrs, targets: []const [4]u8) error{TooManyEntries}!void {
        if (targets.len > max_bond_arp_targets) return error.TooManyEntries;
        @memcpy(self.bond_arp_ip_targets[0..targets.len], targets);
        self.bond_arp_ip_targets_len = @intCast(targets.len);
    }

    pub fn getMacvlanMacAddrs(self: *const LinkAttrs) []const [6]u8 {
        return self.macvlan_mac_addrs[0..self.macvlan_mac_addrs_len];
    }

    pub fn setMacvlanMacAddrs(self: *LinkAttrs, addrs: []const [6]u8) error{TooManyEntries}!void {
        if (addrs.len > max_macvlan_mac_addrs) return error.TooManyEntries;
        @memcpy(self.macvlan_mac_addrs[0..addrs.len], addrs);
        self.macvlan_mac_addrs_len = @intCast(addrs.len);
    }
};

// Capacity of the inline lists a LinkAttrs carries.
pub const max_alt_names = 4;
// Size of one alternative name including its terminator (ALTIFNAMSIZ).
pub const alt_name_size = 128;
pub const max_vlan_qos = 16;
pub const max_bond_arp_targets = 16;
pub const max_macvlan_mac_addrs = 16;

// LinkNamespace names the network namespace a link is created in or moved to.
pub const LinkNamespace = union(enum) {
    // The namespace of a process (IFLA_NET_NS_PID).
    pid: u32,
    // An open namespace file descriptor (IFLA_NET_NS_FD).
    fd: i32,
};

// VlanQosMapping is one entry of a VLAN priority map. For ingress `from` is
// the VLAN priority and `to` the packet priority; for egress the reverse.
pub const VlanQosMapping = extern struct {
    from: u32 = 0,
    to: u32 = 0,
};

// VLAN_FLAG_* bits for vlan_flags and vlan_flags_mask.
pub const VLAN_FLAG_REORDER_HDR: u32 = 0x1;
pub const VLAN_FLAG_GVRP: u32 = 0x2;
pub const VLAN_FLAG_LOOSE_BINDING: u32 = 0x4;
pub const VLAN_FLAG_MVRP: u32 = 0x8;
pub const VLAN_FLAG_BRIDGE_BINDING: u32 = 0x10;

// MacvlanMode holds the kernel's MACVLAN_MODE_* values; .default sends no
// mode and lets the kernel pick (vepa).
pub const MacvlanMode = enum(u32) {
    default = 0,
    private = 1,
    vepa = 2,
    bridge = 4,
    passthru = 8,
    source = 16,
    _,
};

pub const MACVLAN_FLAG_NOPROMISC: u16 = 1;
pub const MACVLAN_FLAG_NODST: u16 = 2;

pub const IpvlanMode = enum(u16) {
    l2 = 0,
    l3 = 1,
    l3s = 2,
    _,
};

// IpvlanFlag is the value of IFLA_IPVLAN_FLAGS: no bit for bridge mode, or
// IPVLAN_F_PRIVATE or IPVLAN_F_VEPA.
pub const IpvlanFlag = enum(u16) {
    bridge = 0,
    private = 1,
    vepa = 2,
    _,
};

pub const BondMode = enum(u8) {
    balance_rr = 0,
    active_backup = 1,
    balance_xor = 2,
    broadcast = 3,
    ieee802_3ad = 4,
    balance_tlb = 5,
    balance_alb = 6,
    _,

    const names = [_][]const u8{
        "balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb",
    };

    pub fn toString(self: BondMode) []const u8 {
        return nameOf(&names, @backingInt(self));
    }

    pub fn fromString(s: []const u8) ?BondMode {
        return @fromBackingInt(indexOfName(&names, s) orelse return null);
    }
};

pub const BondXmitHashPolicy = enum(u8) {
    layer2 = 0,
    layer3_4 = 1,
    layer2_3 = 2,
    encap2_3 = 3,
    encap3_4 = 4,
    vlan_srcmac = 5,
    _,

    const names = [_][]const u8{
        "layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4", "vlan+srcmac",
    };

    pub fn toString(self: BondXmitHashPolicy) []const u8 {
        return nameOf(&names, @backingInt(self));
    }

    pub fn fromString(s: []const u8) ?BondXmitHashPolicy {
        return @fromBackingInt(indexOfName(&names, s) orelse return null);
    }
};

pub const BondLacpRate = enum(u8) {
    slow = 0,
    fast = 1,
    _,

    const names = [_][]const u8{ "slow", "fast" };

    pub fn toString(self: BondLacpRate) []const u8 {
        return nameOf(&names, @backingInt(self));
    }

    pub fn fromString(s: []const u8) ?BondLacpRate {
        return @fromBackingInt(indexOfName(&names, s) orelse return null);
    }
};

pub const BondAdSelect = enum(u8) {
    stable = 0,
    bandwidth = 1,
    count = 2,
    _,
};

pub const BondArpValidate = enum(u32) {
    none = 0,
    active = 1,
    backup = 2,
    all = 3,
    filter = 4,
    filter_active = 5,
    filter_backup = 6,
    _,
};

pub const BondArpAllTargets = enum(u32) {
    any = 0,
    all = 1,
    _,
};

pub const BondPrimaryReselect = enum(u8) {
    always = 0,
    better = 1,
    failure = 2,
    _,
};

pub const BondFailOverMac = enum(u8) {
    none = 0,
    active = 1,
    follow = 2,
    _,
};

fn nameOf(names: []const []const u8, value: u8) []const u8 {
    return if (value < names.len) names[value] else "unknown";
}

fn indexOfName(names: []const []const u8, s: []const u8) ?u8 {
    for (names, 0..) |name, i| {
        if (std.mem.eql(u8, name, s)) return @intCast(i);
    }
    return null;
}

// BondAdInfo is the 802.3ad state of a bond.
pub const BondAdInfo = struct {
    aggregator_id: u16 = 0,
    num_ports: u16 = 0,
    actor_key: u16 = 0,
    partner_key: u16 = 0,
    partner_mac: ?[6]u8 = null,
};

pub const BondSlaveState = enum(u8) {
    active = 0,
    backup = 1,
    _,
};

pub const BondSlaveMiiStatus = enum(u8) {
    up = 0,
    going_down = 1,
    down = 2,
    going_back = 3,
    _,
};

// BondSlave is the bonding state of a link enslaved to a bond.
pub const BondSlave = struct {
    state: BondSlaveState = .active,
    mii_status: BondSlaveMiiStatus = .up,
    link_failure_count: u32 = 0,
    perm_hardware_addr: ?[6]u8 = null,
    queue_id: u16 = 0,
    aggregator_id: u16 = 0,
    ad_actor_oper_port_state: u8 = 0,
    ad_partner_oper_port_state: u16 = 0,
};

pub const GeneveDf = enum(u8) {
    unset = 0,
    set = 1,
    inherit = 2,
    _,
};

pub const IpoibMode = enum(u16) {
    datagram = 0,
    connected = 1,
    _,
};

pub const HsrProtocol = enum(u8) {
    hsr = 0,
    prp = 1,
    _,
};

// CanInfo is the state of a CAN controller.
pub const CanInfo = struct {
    // Bit timing in effect.
    bitrate: u32 = 0,
    sample_point: u32 = 0,
    time_quanta: u32 = 0,
    propagation_segment: u32 = 0,
    phase_segment1: u32 = 0,
    phase_segment2: u32 = 0,
    sync_jump_width: u32 = 0,
    bitrate_prescaler: u32 = 0,
    // Hardware limits of the bit timing.
    name: [16]u8 = @splat(0),
    name_len: u8 = 0,
    time_segment1_min: u32 = 0,
    time_segment1_max: u32 = 0,
    time_segment2_min: u32 = 0,
    time_segment2_max: u32 = 0,
    sync_jump_width_max: u32 = 0,
    bitrate_prescaler_min: u32 = 0,
    bitrate_prescaler_max: u32 = 0,
    bitrate_prescaler_inc: u32 = 0,
    clock_frequency: u32 = 0,
    // CAN_STATE_* value.
    state: u32 = 0,
    // CAN_CTRLMODE_* bits: which modes were set, and their values.
    mask: u32 = 0,
    flags: u32 = 0,
    tx_error: u16 = 0,
    rx_error: u16 = 0,
    restart_ms: u32 = 0,

    pub fn getName(self: *const CanInfo) []const u8 {
        return self.name[0..self.name_len];
    }
};

// VfInfo is the configuration of one SR-IOV virtual function.
pub const VfInfo = struct {
    id: u32 = 0,
    mac: [6]u8 = @splat(0),
    vlan: u32 = 0,
    qos: u32 = 0,
    // Ethertype of the VLAN tag, host byte order.
    vlan_proto: u16 = 0,
    // Maximum transmit rate as reported by the legacy attribute.
    tx_rate: u32 = 0,
    spoofchk: bool = false,
    // IFLA_VF_LINK_STATE_* value: 0 auto, 1 enabled, 2 disabled.
    link_state: u32 = 0,
    max_tx_rate: u32 = 0,
    min_tx_rate: u32 = 0,
    rss_query: bool = false,
    trust: bool = false,
    rx_packets: u64 = 0,
    tx_packets: u64 = 0,
    rx_bytes: u64 = 0,
    tx_bytes: u64 = 0,
    multicast: u64 = 0,
    broadcast: u64 = 0,
    rx_dropped: u64 = 0,
    tx_dropped: u64 = 0,
};

// LinkXdp describes the XDP program attached to a link.
pub const LinkXdp = struct {
    // Program to attach on creation; null sends no XDP attribute.
    fd: ?i32 = null,
    attached: bool = false,
    // How the program is attached: 0 none, 1 driver, 2 generic (skb),
    // 3 hardware offload, 4 several modes at once.
    attach_mode: u8 = 0,
    flags: u32 = 0,
    prog_id: u32 = 0,
};

// PeerAttrs describes the peer device created together with a paired link.
pub const PeerAttrs = struct {
    name: [16]u8 = @splat(0),
    name_len: u8 = 0,
    // Set by setName when the name did not fit, like LinkAttrs.name_truncated.
    name_truncated: bool = false,
    mtu: u32 = 0,
    num_tx_queues: u32 = 0,
    num_rx_queues: u32 = 0,
    gso_max_segs: u32 = 0,
    gso_max_size: u32 = 0,
    hardware_addr: ?[6]u8 = null,
    // Bring the peer up on creation.
    up: bool = false,
    // veth only: transmit queue length (negative = not set) and the network
    // namespace the peer is created in.
    tx_qlen: i32 = -1,
    namespace: ?LinkNamespace = null,

    pub fn getName(self: *const PeerAttrs) []const u8 {
        return self.name[0..self.name_len];
    }

    // Keeps at most IFNAMSIZ-1 bytes of `name`; a longer one also sets
    // name_truncated, which makes linkAdd fail.
    pub fn setName(self: *PeerAttrs, name: []const u8) void {
        const len = @min(name.len, self.name.len - 1);
        @memcpy(self.name[0..len], name[0..len]);
        self.name[len] = 0;
        self.name_len = @intCast(len);
        self.name_truncated = len < name.len;
    }
};

pub const NetkitMode = enum(u32) {
    l2 = 0,
    l3 = 1,
    _,
};

pub const NetkitPolicy = enum(u32) {
    forward = 0,
    blackhole = 2,
    _,
};

pub const NetkitScrub = enum(u32) {
    none = 0,
    default = 1,
    _,
};

pub const TuntapMode = enum(u16) {
    tun = nl.IFF_TUN,
    tap = nl.IFF_TAP,
    _,
};

// LinkType identifies the type of a link.
pub const LinkType = enum {
    device,
    dummy,
    ifb,
    bridge,
    vlan,
    veth,
    macvlan,
    macvtap,
    tuntap,
    vxlan,
    ipvlan,
    bond,
    geneve,
    gretap,
    gretun,
    iptun,
    ip6tnl,
    sit,
    vti,
    vrf,
    wireguard,
    netkit,
    ipvtap,
    erspan,
    gtp,
    xfrm,
    ipoib,
    can,
    bareudp,
    hsr,
    openvswitch,
    generic,

    pub fn toString(self: LinkType) []const u8 {
        return switch (self) {
            .device => "device",
            .dummy => "dummy",
            .ifb => "ifb",
            .bridge => "bridge",
            .vlan => "vlan",
            .veth => "veth",
            .macvlan => "macvlan",
            .macvtap => "macvtap",
            .tuntap => "tuntap",
            .vxlan => "vxlan",
            .ipvlan => "ipvlan",
            .bond => "bond",
            .geneve => "geneve",
            .gretap => "gretap",
            .gretun => "gre",
            .iptun => "ipip",
            .ip6tnl => "ip6tnl",
            .sit => "sit",
            .vti => "vti",
            .vrf => "vrf",
            .wireguard => "wireguard",
            .netkit => "netkit",
            .ipvtap => "ipvtap",
            .erspan => "erspan",
            .gtp => "gtp",
            .xfrm => "xfrm",
            .ipoib => "ipoib",
            .can => "can",
            .bareudp => "bareudp",
            .hsr => "hsr",
            .openvswitch => "openvswitch",
            .generic => "generic",
        };
    }

    pub fn fromString(s: []const u8) LinkType {
        const map = std.StaticStringMap(LinkType).initComptime(.{
            .{ "device", .device },
            .{ "dummy", .dummy },
            .{ "ifb", .ifb },
            .{ "bridge", .bridge },
            .{ "vlan", .vlan },
            .{ "veth", .veth },
            .{ "macvlan", .macvlan },
            .{ "macvtap", .macvtap },
            .{ "tuntap", .tuntap },
            .{ "vxlan", .vxlan },
            .{ "ipvlan", .ipvlan },
            .{ "bond", .bond },
            .{ "geneve", .geneve },
            .{ "gretap", .gretap },
            .{ "gre", .gretun },
            .{ "ipip", .iptun },
            .{ "ip6tnl", .ip6tnl },
            .{ "sit", .sit },
            .{ "vti", .vti },
            .{ "vrf", .vrf },
            .{ "wireguard", .wireguard },
            .{ "netkit", .netkit },
            // Kinds the kernel reports that map onto an existing type.
            .{ "tun", .tuntap },
            .{ "ip6gretap", .gretap },
            .{ "ip6gre", .gretun },
            .{ "vti6", .vti },
            .{ "ip6erspan", .erspan },
            .{ "ipvtap", .ipvtap },
            .{ "erspan", .erspan },
            .{ "gtp", .gtp },
            .{ "xfrm", .xfrm },
            .{ "ipoib", .ipoib },
            .{ "can", .can },
            .{ "bareudp", .bareudp },
            .{ "hsr", .hsr },
            .{ "openvswitch", .openvswitch },
        });
        return map.get(s) orelse .generic;
    }
};

// Addr represents an IP address from netlink.
pub const Addr = struct {
    ip: nl.Address,
    prefix_len: u8,
    label: [16]u8 = @splat(0),
    label_len: u8 = 0,
    // Set by setLabel when the label did not fit. Requests for such an address
    // fail with error.LabelTooLong.
    label_truncated: bool = false,
    flags: u32 = 0,
    scope: u8 = 0,
    peer: ?IPNet = null,
    broadcast: ?nl.Address = null,
    preferred_lft: u32 = 0,
    valid_lft: u32 = 0,
    link_index: i32 = 0,
    protocol: u8 = 0,
    // Metric of the prefix route the kernel installs for the address
    // (IFA_RT_PRIORITY); 0 leaves the kernel default.
    metric: u32 = 0,

    // Whether both addresses have a peer with the same address and prefix
    // length, or neither has one.
    pub fn peerEql(self: *const Addr, other: *const Addr) bool {
        const a = self.peer orelse return other.peer == null;
        const b = other.peer orelse return false;
        return a.eql(&b);
    }

    // Prints `$ip/$prefix_len $label`, without the label when there is none.
    pub fn format(self: Addr, writer: anytype) !void {
        try self.ip.format(writer);
        try writer.print("/{d}", .{self.prefix_len});
        if (self.label_len > 0) try writer.print(" {s}", .{self.getLabel()});
    }

    pub fn getLabel(self: *const Addr) []const u8 {
        return self.label[0..self.label_len];
    }

    // Keeps at most 15 bytes of `lbl`; a longer one also sets label_truncated.
    pub fn setLabel(self: *Addr, lbl: []const u8) void {
        const len = @min(lbl.len, self.label.len - 1);
        @memcpy(self.label[0..len], lbl[0..len]);
        self.label[len] = 0;
        self.label_len = @intCast(len);
        self.label_truncated = len < lbl.len;
    }

    pub fn eql(self: *const Addr, other: *const Addr) bool {
        return self.ip.eql(other.ip) and self.prefix_len == other.prefix_len;
    }

    pub fn family(self: *const Addr) u8 {
        return nl.getIPFamily(self.ip);
    }

    pub fn ipNet(self: *const Addr) IPNet {
        return .{
            .ip = self.ip,
            .prefix_len = self.prefix_len,
        };
    }
};

pub const IPNet = struct {
    ip: nl.Address,
    prefix_len: u8,

    pub fn eql(self: *const IPNet, other: *const IPNet) bool {
        return self.ip.eql(other.ip) and self.prefix_len == other.prefix_len;
    }

    pub fn contains(self: *const IPNet, addr: nl.Address) bool {
        const self_bytes = self.ip.toBytes();
        const addr_bytes = addr.toBytes();
        if (self_bytes.len != addr_bytes.len) return false;

        // A prefix longer than the address means the whole address.
        const prefix_len = @min(@as(usize, self.prefix_len), self_bytes.len * 8);
        const full_bytes = prefix_len / 8;
        const rem_bits = prefix_len % 8;

        var i: usize = 0;
        while (i < full_bytes) : (i += 1) {
            if (self_bytes[i] != addr_bytes[i]) return false;
        }
        if (rem_bits > 0 and i < self_bytes.len) {
            const mask: u8 = @as(u8, 0xFF) << @intCast(8 - rem_bits);
            if ((self_bytes[i] & mask) != (addr_bytes[i] & mask)) return false;
        }
        return true;
    }
};

// Ip6tnlEncap describes an IPv6 LWT tunnel encapsulation attached to a route.
// Wire format: RTA_ENCAP_TYPE = LWTUNNEL_ENCAP_IP6, RTA_ENCAP = nested
// LWTUNNEL_IP6_* attributes. ID and FLAGS are transmitted in network byte
// order; matches the upstream IP6tnlEncap fix.
pub const Ip6tnlEncap = struct {
    id: u64 = 0,
    dst: ?[16]u8 = null,
    src: ?[16]u8 = null,
    hoplimit: u8 = 0,
    tc: u8 = 0,
    flags: u16 = 0,
};

// Maximum number of RTA_MULTIPATH nexthops a Route carries inline.
pub const max_multipath = 16;

const route_encap = @import("route_encap.zig");

// Lightweight tunnel encapsulation of a route or of one of its nexthops.
pub const Encap = route_encap.Encap;
// A stack of MPLS labels.
pub const MplsStack = route_encap.MplsStack;

// Nexthop flags (rtnh_flags), used by NexthopInfo.flags and, in its low
// byte, by Route.flags.
pub const RTNH_F_DEAD: u8 = 1;
pub const RTNH_F_PERVASIVE: u8 = 2;
pub const RTNH_F_ONLINK: u8 = 4;
pub const RTNH_F_OFFLOAD: u8 = 8;
pub const RTNH_F_LINKDOWN: u8 = 16;
pub const RTNH_F_UNRESOLVED: u8 = 32;
pub const RTNH_F_TRAP: u8 = 64;

fn optAddressEql(a: ?nl.Address, b: ?nl.Address) bool {
    const x = a orelse return b == null;
    const y = b orelse return false;
    return x.eql(y);
}

fn writeOptAddress(writer: anytype, addr: ?nl.Address) !void {
    if (addr) |a| try a.format(writer) else try writer.writeAll("<nil>");
}

// Writes the names of the nexthop flags that have one, like `[onlink]`.
fn writeNexthopFlags(writer: anytype, flags: u32) !void {
    try writer.writeAll("[");
    var sep: []const u8 = "";
    if (flags & RTNH_F_ONLINK != 0) {
        try writer.writeAll("onlink");
        sep = " ";
    }
    if (flags & RTNH_F_PERVASIVE != 0) try writer.print("{s}pervasive", .{sep});
    try writer.writeAll("]");
}

// NexthopInfo is one nexthop of a multipath route.
pub const NexthopInfo = struct {
    link_index: i32 = 0,
    // Weight minus one, as the kernel stores it.
    hops: u8 = 0,
    // Mask of RTNH_F_*. State the kernel reports here (dead, link down,
    // offloaded, trapping) is not sent back.
    flags: u8 = 0,
    gw: ?nl.Address = null,
    // Gateway of a different address family than the route (RTA_VIA).
    via: ?nl.Address = null,
    // Label stack that replaces the incoming label (RTA_NEWDST); nexthops of
    // MPLS routes only.
    new_dst: ?MplsStack = null,
    // Encapsulation applied to packets leaving through this nexthop.
    encap: ?Encap = null,

    pub fn eql(self: *const NexthopInfo, other: *const NexthopInfo) bool {
        return self.link_index == other.link_index and
            self.hops == other.hops and
            self.flags == other.flags and
            optAddressEql(self.gw, other.gw) and
            optAddressEql(self.via, other.via) and
            route_encap.optMplsStackEql(self.new_dst, other.new_dst) and
            route_encap.optEncapEql(self.encap, other.encap);
    }

    // Prints like `{Ifindex: 2 Weight: 1 Gw: 10.0.0.1 Flags: [onlink]}`.
    pub fn format(self: NexthopInfo, writer: anytype) !void {
        try writer.print("{{Ifindex: {d}", .{self.link_index});
        if (self.new_dst) |stack| {
            try writer.writeAll(" NewDst: ");
            try stack.format(writer);
        }
        if (self.encap) |encap| {
            try writer.writeAll(" Encap: ");
            try encap.format(writer);
        }
        if (self.via) |via| {
            try writer.writeAll(" Via: ");
            try via.format(writer);
        }
        try writer.print(" Weight: {d} Gw: ", .{@as(u16, self.hops) + 1});
        try writeOptAddress(writer, self.gw);
        try writer.writeAll(" Flags: ");
        try writeNexthopFlags(writer, self.flags);
        try writer.writeAll("}");
    }
};

// RouteCacheInfo is the RTA_CACHEINFO attribute (struct rta_cacheinfo) of a
// route. Times are in clock ticks (hundredths of a second).
pub const RouteCacheInfo = extern struct {
    users: u32 = 0,
    age: u32 = 0,
    expires: i32 = 0,
    error_: u32 = 0,
    used: u32 = 0,
    id: u32 = 0,
    ts: u32 = 0,
    tsage: u32 = 0,
};

// Longest congestion control algorithm name, without the terminating zero.
pub const max_congctl_name = 15;

// Route represents a netlink route.
pub const Route = struct {
    link_index: i32 = 0,
    // Input interface (RTA_IIF), reported for a lookup of a received packet.
    iif_index: i32 = 0,
    scope: Scope = .universe,
    dst: ?IPNet = null,
    // Preferred source address of packets sent through the route
    // (RTA_PREFSRC), what `ip route` calls src.
    src: ?nl.Address = null,
    // Source prefix packets must match to use the route (RTA_SRC), what
    // `ip route` calls from. IPv6 only: the kernel refuses it for IPv4.
    src_net: ?IPNet = null,
    gw: ?nl.Address = null,
    protocol: RouteProtocol = .boot,
    priority: u32 = 0,
    family: u8 = 0,
    table: u32 = nl.RT_TABLE_MAIN,
    type_: u8 = nl.RTN_UNICAST,
    tos: u8 = 0,
    // Mask of RTNH_F_* and, in listed routes, RTM_F_*. State the kernel
    // reports here (dead, link down, offloaded, trapping) is not sent back.
    flags: u32 = 0,
    // Incoming label of an MPLS route; makes the route an AF_MPLS route
    // when there is no `dst`.
    mpls_dst: ?u32 = null,
    // Label stack that replaces the incoming label (RTA_NEWDST); MPLS routes
    // only.
    new_dst: ?MplsStack = null,
    // Lightweight tunnel encapsulation; null = not set.
    encap: ?Encap = null,
    // Routing realm (RTA_FLOW); 0 = unset.
    realm: u32 = 0,
    // IPv6 router preference (RTA_PREF): 0 medium, 1 high, 3 low.
    pref: ?u8 = null,
    // Route metrics (RTA_METRICS) as the kernel stores them; 0 = unset.
    // `rtt` is in eighths and `rttvar` in quarters of a millisecond,
    // `rto_min` in milliseconds.
    mtu: u32 = 0,
    window: u32 = 0,
    rtt: u32 = 0,
    rttvar: u32 = 0,
    ssthresh: u32 = 0,
    cwnd: u32 = 0,
    advmss: u32 = 0,
    reordering: u32 = 0,
    hoplimit: u32 = 0,
    initcwnd: u32 = 0,
    features: u32 = 0,
    rto_min: u32 = 0,
    initrwnd: u32 = 0,
    quickack: u32 = 0,
    fastopen_no_cookie: u32 = 0,
    // Congestion control algorithm; use setCongctl/getCongctl.
    congctl: [max_congctl_name]u8 = @splat(0),
    congctl_len: u8 = 0,
    // Metrics the kernel must not adjust, as a mask of 1 << RTAX_* (RTAX_LOCK).
    // `mtu_lock` and `rto_min_lock` are the two commonly used bits of it:
    // setting either the flag or the bit locks the metric, and a listed
    // route has both.
    metrics_lock: u32 = 0,
    mtu_lock: bool = false,
    rto_min_lock: bool = false,
    // RTA_EXPIRES: remaining lifetime of the route in seconds; null = no
    // limit, 0 = expires at once (or has less than a second left).
    expires: ?u32 = null,
    // Reference counts and timers of the route (RTA_CACHEINFO); query-only.
    cache_info: ?RouteCacheInfo = null,
    // LWT IP6 tunnel encapsulation; null = not set. Shorthand for an `encap`
    // of `.ip6`, which takes precedence when both are set; a listed route
    // with this encapsulation has both.
    encap_ip6: ?Ip6tnlEncap = null,
    // Gateway of a different address family than the route (RTA_VIA), for
    // example an IPv4 route through an IPv6 nexthop.
    via: ?nl.Address = null,
    // Id of a nexthop object or group to route through (RTA_NH_ID); 0 = unset.
    // A listed route also has the gateways, interface and encapsulation of
    // the nexthop; the kernel refuses them together with an id, so requests
    // for a route with an id leave them out.
    nh_id: u32 = 0,
    // Multipath nexthops (RTA_MULTIPATH); use setMultipath/getMultipath.
    multipath: [max_multipath]NexthopInfo = @splat(.{}),
    multipath_len: u8 = 0,

    pub fn getMultipath(self: *const Route) []const NexthopInfo {
        return self.multipath[0..self.multipath_len];
    }

    pub fn setMultipath(self: *Route, nexthops: []const NexthopInfo) error{TooManyNexthops}!void {
        if (nexthops.len > max_multipath) return error.TooManyNexthops;
        @memcpy(self.multipath[0..nexthops.len], nexthops);
        self.multipath_len = @intCast(nexthops.len);
    }

    pub fn getCongctl(self: *const Route) []const u8 {
        return self.congctl[0..self.congctl_len];
    }

    pub fn setCongctl(self: *Route, name: []const u8) error{NameTooLong}!void {
        if (name.len > max_congctl_name) return error.NameTooLong;
        self.congctl = @splat(0);
        @memcpy(self.congctl[0..name.len], name);
        self.congctl_len = @intCast(name.len);
    }

    // The encapsulation of the route: `encap`, or else `encap_ip6`.
    pub fn getEncap(self: *const Route) ?Encap {
        if (self.encap) |encap| return encap;
        if (self.encap_ip6) |ip6| return .{ .ip6 = ip6 };
        return null;
    }

    pub fn setFlag(self: *Route, flag: u32) void {
        self.flags |= flag;
    }

    pub fn clearFlag(self: *Route, flag: u32) void {
        self.flags &= ~flag;
    }

    // Whether two routes describe the same route: destination, source,
    // gateways, interfaces, nexthops, encapsulation and the header fields.
    // The address family, the metrics other than the hop limit, and the
    // lifetime are not compared.
    pub fn eql(self: *const Route, other: *const Route) bool {
        const dst_eq = if (self.dst) |sd|
            (if (other.dst) |od| sd.eql(&od) else false)
        else
            other.dst == null;
        if (self.multipath_len != other.multipath_len) return false;
        for (self.getMultipath(), other.getMultipath()) |*a, *b| {
            if (!a.eql(b)) return false;
        }

        return self.link_index == other.link_index and
            self.iif_index == other.iif_index and
            dst_eq and
            optAddressEql(self.src, other.src) and
            std.meta.eql(self.src_net, other.src_net) and
            optAddressEql(self.gw, other.gw) and
            optAddressEql(self.via, other.via) and
            self.scope == other.scope and
            @backingInt(self.protocol) == @backingInt(other.protocol) and
            self.priority == other.priority and
            self.realm == other.realm and
            self.table == other.table and
            self.type_ == other.type_ and
            self.tos == other.tos and
            self.hoplimit == other.hoplimit and
            self.flags == other.flags and
            std.meta.eql(self.mpls_dst, other.mpls_dst) and
            route_encap.optMplsStackEql(self.new_dst, other.new_dst) and
            route_encap.optEncapEql(self.getEncap(), other.getEncap()) and
            self.nh_id == other.nh_id;
    }

    // Prints like
    // `{Ifindex: 2 Dst: 10.0.0.0/24 Src: <nil> Gw: 10.0.0.1 Flags: [] Table: 254 Realm: 0}`.
    pub fn format(self: Route, writer: anytype) !void {
        try writer.writeAll("{");
        if (self.multipath_len == 0) try writer.print("Ifindex: {d} ", .{self.link_index});
        if (self.mpls_dst) |label| {
            try writer.print("Dst: {d}", .{label});
        } else if (self.dst) |dst| {
            try writer.writeAll("Dst: ");
            try dst.ip.format(writer);
            try writer.print("/{d}", .{dst.prefix_len});
        } else {
            try writer.writeAll("Dst: <nil>");
        }
        if (self.new_dst) |stack| {
            try writer.writeAll(" NewDst: ");
            try stack.format(writer);
        }
        if (self.getEncap()) |encap| {
            try writer.writeAll(" Encap: ");
            try encap.format(writer);
        }
        if (self.via) |via| {
            try writer.writeAll(" Via: ");
            try via.format(writer);
        }
        try writer.writeAll(" Src: ");
        try writeOptAddress(writer, self.src);
        try writer.writeAll(" Gw: ");
        if (self.multipath_len > 0) {
            try writer.writeAll("[");
            for (self.getMultipath(), 0..) |nh, i| {
                if (i > 0) try writer.writeAll(" ");
                try nh.format(writer);
            }
            try writer.writeAll("]");
        } else {
            try writeOptAddress(writer, self.gw);
        }
        try writer.writeAll(" Flags: ");
        try writeNexthopFlags(writer, self.flags);
        try writer.print(" Table: {d} Realm: {d}", .{ self.table, self.realm });
        if (self.expires) |expires| try writer.print(" Expires: {d}sec", .{expires});
        if (self.nh_id != 0) try writer.print(" NHID: {d}", .{self.nh_id});
        try writer.writeAll("}");
    }
};

// Maximum number of members a Nexthop group carries inline.
pub const max_nexthop_group = 32;

// NexthopGroupMember is one member of a nexthop group.
pub const NexthopGroupMember = struct {
    // Id of an existing nexthop to include in the group.
    id: u32 = 0,
    // Relative weight. Zero is treated as 1. Older kernels refuse weights
    // above 256.
    weight: u16 = 0,
};

// NexthopResilientGroup configures a resilient nexthop group. Timers are in
// seconds.
pub const NexthopResilientGroup = struct {
    buckets: u16 = 0,
    idle_timer: u32 = 0,
    unbalanced_timer: u32 = 0,
    // Query-only: how long the group has been unbalanced.
    unbalanced_time: u64 = 0,
};

// Nexthop represents a nexthop object (`ip nexthop`).
pub const Nexthop = struct {
    // 0 lets the kernel pick an id on creation.
    id: u32 = 0,
    // Address family. 0 takes it from the gateway, or IPv4 without one, so
    // an IPv6 nexthop without a gateway has to name it. Ignored for a group.
    family: u8 = 0,
    blackhole: bool = false,
    oif: u32 = 0,
    gateway: ?nl.Address = null,
    protocol: RouteProtocol = .unspec,
    // Group members; use setGroup/getGroup.
    group: [max_nexthop_group]NexthopGroupMember = @splat(.{}),
    group_len: u8 = 0,
    group_type: u16 = nl.NEXTHOP_GRP_TYPE_MPATH,
    resilient: ?NexthopResilientGroup = null,

    pub fn getGroup(self: *const Nexthop) []const NexthopGroupMember {
        return self.group[0..self.group_len];
    }

    pub fn setGroup(self: *Nexthop, members: []const NexthopGroupMember) error{TooManyNexthops}!void {
        if (members.len > max_nexthop_group) return error.TooManyNexthops;
        @memcpy(self.group[0..members.len], members);
        self.group_len = @intCast(members.len);
    }

    // Prints `{ID: 1 Blackhole: false OIF: 2 Gateway: 10.0.0.1 Protocol: 4}`,
    // with `<nil>` for a missing gateway.
    pub fn format(self: Nexthop, writer: anytype) !void {
        try writer.print("{{ID: {d} Blackhole: {} OIF: {d} Gateway: ", .{ self.id, self.blackhole, self.oif });
        if (self.gateway) |gw| try gw.format(writer) else try writer.writeAll("<nil>");
        try writer.print(" Protocol: {d}}}", .{@backingInt(self.protocol)});
    }
};

// Neigh represents a link layer neighbor from netlink.
pub const Neigh = struct {
    link_index: i32 = 0,
    family: u8 = 0,
    state: u16 = 0,
    type_: u8 = 0,
    flags: u8 = 0,
    flags_ext: u32 = 0,
    // Destination address. All zeros when the entry has none, as for a
    // bridge FDB entry.
    ip: nl.Address = .{ .v4 = .{ 0, 0, 0, 0 } },
    hardware_addr: ?[6]u8 = null,
    // Link-layer address that is itself an IP address, as on a GRE or other
    // tunnel device (NHRP). Takes precedence over hardware_addr when sending.
    ll_ip_addr: ?nl.Address = null,
    vlan: u16 = 0,
    vni: u32 = 0,
    master_index: i32 = 0,
    // VXLAN FDB: UDP destination port of the remote, in host byte order.
    port: u16 = 0,
    // VXLAN FDB: index of the device used to reach the remote (NDA_IFINDEX).
    via_index: i32 = 0,
    // VXLAN FDB: source VNI of an entry on a device in metadata mode.
    src_vni: u32 = 0,
    // FDB: id of the nexthop object or group the entry points to.
    nh_id: u32 = 0,
    // Originator of the entry (RTPROT_*).
    protocol: u8 = 0,
    // Query-only cache times in clock ticks: since the last reachability
    // confirmation, since the entry was last used, and since its state
    // last changed.
    confirmed: u32 = 0,
    used: u32 = 0,
    updated: u32 = 0,

    pub fn eql(self: *const Neigh, other: *const Neigh) bool {
        return self.ip.eql(other.ip) and
            self.link_index == other.link_index and
            self.state == other.state;
    }

    // Prints `$ip $mac`; an entry without a hardware address prints only
    // the address.
    pub fn format(self: Neigh, writer: anytype) !void {
        try self.ip.format(writer);
        if (self.hardware_addr) |hw| {
            try writer.print(" {x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}", .{ hw[0], hw[1], hw[2], hw[3], hw[4], hw[5] });
        }
    }
};

// parseIPNet parses a CIDR string into an IPNet.
pub fn parseIPNet(cidr: []const u8) !IPNet {
    var slash_pos: ?usize = null;
    for (cidr, 0..) |c, i| {
        if (c == '/') {
            slash_pos = i;
            break;
        }
    }
    const sp = slash_pos orelse return error.InvalidCIDR;
    const ip_str = cidr[0..sp];
    const prefix_str = cidr[sp + 1 ..];
    const prefix_len: u8 = @intCast(parseDigits(prefix_str, 10, 3, 128) catch return error.InvalidCIDR);
    const ip = try parseIP(ip_str);
    if (prefix_len > @as(u8, if (ip == .v4) 32 else 128)) return error.InvalidCIDR;
    return .{ .ip = ip, .prefix_len = prefix_len };
}

pub fn parseIP(ip_str: []const u8) !nl.Address {
    // check if IPv6 (contains ':')
    for (ip_str) |c| {
        if (c == ':') return parseIPv6(ip_str);
    }
    return parseIPv4(ip_str);
}

// Strict dotted-quad notation. An octet with a leading zero is rejected
// because some parsers read it as octal.
fn parseIPv4(s: []const u8) !nl.Address {
    var result: [4]u8 = undefined;
    var iter = std.mem.splitScalar(u8, s, '.');
    for (&result) |*octet| {
        const part = iter.next() orelse return error.InvalidIP;
        octet.* = @intCast(try parseDigits(part, 10, 3, 255));
        if (part.len > 1 and part[0] == '0') return error.InvalidIP;
    }
    if (iter.next() != null) return error.InvalidIP;
    return .{ .v4 = result };
}

// A number of 1 to `max_len` digits and nothing else: unlike
// std.fmt.parseInt, no sign and no underscores.
fn parseDigits(s: []const u8, base: u8, max_len: usize, max: u32) !u32 {
    if (s.len == 0 or s.len > max_len) return error.InvalidIP;
    var value: u32 = 0;
    for (s) |c| value = value * base + (std.fmt.charToDigit(c, base) catch return error.InvalidIP);
    if (value > max) return error.InvalidIP;
    return value;
}

fn parseIPv6(s: []const u8) !nl.Address {
    var result: [16]u8 = @splat(0);
    if (std.mem.indexOf(u8, s, "::")) |pos| {
        // "::" stands for at least one group of zeros.
        var tail: [16]u8 = @splat(0);
        const head_len = try parseIPv6Groups(s[0..pos], &result, false);
        const tail_len = try parseIPv6Groups(s[pos + 2 ..], &tail, true);
        if (head_len + tail_len > 14) return error.InvalidIP;
        @memcpy(result[16 - tail_len ..], tail[0..tail_len]);
    } else {
        if (try parseIPv6Groups(s, &result, true) != 16) return error.InvalidIP;
    }
    return .{ .v6 = result };
}

// Parse colon-separated groups into `out` and return the number of bytes
// written. The last group may be a dotted-quad IPv4 address if `allow_v4`.
fn parseIPv6Groups(s: []const u8, out: *[16]u8, allow_v4: bool) !usize {
    if (s.len == 0) return 0;
    var len: usize = 0;
    var iter = std.mem.splitScalar(u8, s, ':');
    while (iter.next()) |part| {
        if (allow_v4 and iter.peek() == null and std.mem.indexOfScalar(u8, part, '.') != null) {
            if (len + 4 > out.len) return error.InvalidIP;
            const v4 = try parseIPv4(part);
            @memcpy(out[len..][0..4], &v4.v4);
            return len + 4;
        }
        if (len + 2 > out.len) return error.InvalidIP;
        std.mem.writeInt(u16, out[len..][0..2], @intCast(try parseDigits(part, 16, 4, 0xffff)), .big);
        len += 2;
    }
    return len;
}

// newIPNet creates an IPNet with a /32 or /128 mask.
pub fn newIPNet(ip: nl.Address) IPNet {
    return .{
        .ip = ip,
        .prefix_len = switch (ip) {
            .v4 => 32,
            .v6 => 128,
        },
    };
}

pub fn computeBroadcast(ip: [4]u8, prefix_len: u8) [4]u8 {
    var result: [4]u8 = undefined;
    for (0..4) |i| {
        const host_bits = if (i * 8 + 8 <= prefix_len) 0 else if (i * 8 >= prefix_len) 8 else 8 - (prefix_len - @as(u8, @intCast(i * 8)));
        const mask: u8 = if (host_bits == 8) 0xFF else (@as(u8, 1) << @intCast(host_bits)) - 1;
        result[i] = ip[i] | mask;
    }
    return result;
}
