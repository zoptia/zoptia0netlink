const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");
const linux = std.os.linux;
const native_endian = @import("builtin").target.cpu.arch.endian();

// Link attributes (IFLA_*) not defined in nl.zig.
pub const IFLA_TARGET_NETNSID: u16 = 46;
pub const IFLA_NEW_IFINDEX: u16 = 49;
pub const IFLA_MIN_MTU: u16 = 50;
pub const IFLA_MAX_MTU: u16 = 51;
pub const IFLA_PROP_LIST: u16 = 52;

// IFLA_EXT_MASK bits.
pub const RTEXT_FILTER_VF: u32 = 1;
pub const RTEXT_FILTER_BRVLAN: u32 = 2;
pub const RTEXT_FILTER_BRVLAN_COMPRESSED: u32 = 4;
pub const RTEXT_FILTER_SKIP_STATS: u32 = 8;
pub const RTEXT_FILTER_MRP: u32 = 16;
pub const RTEXT_FILTER_CFM_CONFIG: u32 = 32;
pub const RTEXT_FILTER_CFM_STATUS: u32 = 64;
pub const RTEXT_FILTER_MST: u32 = 128;
pub const RTEXT_FILTER_NAME_ONLY: u32 = 256;

// veth attributes (IFLA_INFO_DATA of kind "veth").
pub const VETH_INFO_PEER: u16 = 1;

// Entry of a VLAN priority map (IFLA_VLAN_INGRESS_QOS / IFLA_VLAN_EGRESS_QOS).
pub const IFLA_VLAN_QOS_MAPPING: u16 = 1;

// Bridge attributes.
pub const IFLA_BR_FORWARD_DELAY: u16 = 1;
pub const IFLA_BR_HELLO_TIME: u16 = 2;
pub const IFLA_BR_MAX_AGE: u16 = 3;
pub const IFLA_BR_AGEING_TIME: u16 = 4;
pub const IFLA_BR_STP_STATE: u16 = 5;
pub const IFLA_BR_PRIORITY: u16 = 6;
pub const IFLA_BR_VLAN_FILTERING: u16 = 7;
pub const IFLA_BR_VLAN_PROTOCOL: u16 = 8;
pub const IFLA_BR_GROUP_FWD_MASK: u16 = 9;
pub const IFLA_BR_ROOT_ID: u16 = 10;
pub const IFLA_BR_BRIDGE_ID: u16 = 11;
pub const IFLA_BR_ROOT_PORT: u16 = 12;
pub const IFLA_BR_ROOT_PATH_COST: u16 = 13;
pub const IFLA_BR_TOPOLOGY_CHANGE: u16 = 14;
pub const IFLA_BR_TOPOLOGY_CHANGE_DETECTED: u16 = 15;
pub const IFLA_BR_HELLO_TIMER: u16 = 16;
pub const IFLA_BR_TCN_TIMER: u16 = 17;
pub const IFLA_BR_TOPOLOGY_CHANGE_TIMER: u16 = 18;
pub const IFLA_BR_GC_TIMER: u16 = 19;
pub const IFLA_BR_GROUP_ADDR: u16 = 20;
pub const IFLA_BR_FDB_FLUSH: u16 = 21;
pub const IFLA_BR_MCAST_ROUTER: u16 = 22;
pub const IFLA_BR_MCAST_SNOOPING: u16 = 23;
pub const IFLA_BR_MCAST_QUERY_USE_IFADDR: u16 = 24;
pub const IFLA_BR_MCAST_QUERIER: u16 = 25;
pub const IFLA_BR_MCAST_HASH_ELASTICITY: u16 = 26;
pub const IFLA_BR_MCAST_HASH_MAX: u16 = 27;
pub const IFLA_BR_MCAST_LAST_MEMBER_CNT: u16 = 28;
pub const IFLA_BR_MCAST_STARTUP_QUERY_CNT: u16 = 29;
pub const IFLA_BR_MCAST_LAST_MEMBER_INTVL: u16 = 30;
pub const IFLA_BR_MCAST_MEMBERSHIP_INTVL: u16 = 31;
pub const IFLA_BR_MCAST_QUERIER_INTVL: u16 = 32;
pub const IFLA_BR_MCAST_QUERY_INTVL: u16 = 33;
pub const IFLA_BR_MCAST_QUERY_RESPONSE_INTVL: u16 = 34;
pub const IFLA_BR_MCAST_STARTUP_QUERY_INTVL: u16 = 35;
pub const IFLA_BR_NF_CALL_IPTABLES: u16 = 36;
pub const IFLA_BR_NF_CALL_IP6TABLES: u16 = 37;
pub const IFLA_BR_NF_CALL_ARPTABLES: u16 = 38;
pub const IFLA_BR_VLAN_DEFAULT_PVID: u16 = 39;
pub const IFLA_BR_VLAN_STATS_ENABLED: u16 = 41;
pub const IFLA_BR_MCAST_STATS_ENABLED: u16 = 42;
pub const IFLA_BR_MCAST_IGMP_VERSION: u16 = 43;
pub const IFLA_BR_MCAST_MLD_VERSION: u16 = 44;
pub const IFLA_BR_VLAN_STATS_PER_PORT: u16 = 45;
pub const IFLA_BR_MULTI_BOOLOPT: u16 = 46;
pub const IFLA_BR_MCAST_QUERIER_STATE: u16 = 47;
pub const IFLA_BR_FDB_N_LEARNED: u16 = 48;
pub const IFLA_BR_FDB_MAX_LEARNED: u16 = 49;
pub const IFLA_BR_STP_MODE: u16 = 50;

// Bond attributes.
pub const IFLA_BOND_MODE: u16 = 1;
pub const IFLA_BOND_ACTIVE_SLAVE: u16 = 2;
pub const IFLA_BOND_MIIMON: u16 = 3;
pub const IFLA_BOND_UPDELAY: u16 = 4;
pub const IFLA_BOND_DOWNDELAY: u16 = 5;
pub const IFLA_BOND_USE_CARRIER: u16 = 6;
pub const IFLA_BOND_ARP_INTERVAL: u16 = 7;
pub const IFLA_BOND_ARP_IP_TARGET: u16 = 8;
pub const IFLA_BOND_ARP_VALIDATE: u16 = 9;
pub const IFLA_BOND_ARP_ALL_TARGETS: u16 = 10;
pub const IFLA_BOND_PRIMARY: u16 = 11;
pub const IFLA_BOND_PRIMARY_RESELECT: u16 = 12;
pub const IFLA_BOND_FAIL_OVER_MAC: u16 = 13;
pub const IFLA_BOND_XMIT_HASH_POLICY: u16 = 14;
pub const IFLA_BOND_RESEND_IGMP: u16 = 15;
pub const IFLA_BOND_NUM_PEER_NOTIF: u16 = 16;
pub const IFLA_BOND_ALL_SLAVES_ACTIVE: u16 = 17;
pub const IFLA_BOND_MIN_LINKS: u16 = 18;
pub const IFLA_BOND_LP_INTERVAL: u16 = 19;
pub const IFLA_BOND_PACKETS_PER_SLAVE: u16 = 20;
pub const IFLA_BOND_AD_LACP_RATE: u16 = 21;
pub const IFLA_BOND_AD_SELECT: u16 = 22;
pub const IFLA_BOND_AD_INFO: u16 = 23;
pub const IFLA_BOND_AD_ACTOR_SYS_PRIO: u16 = 24;
pub const IFLA_BOND_AD_USER_PORT_KEY: u16 = 25;
pub const IFLA_BOND_AD_ACTOR_SYSTEM: u16 = 26;
pub const IFLA_BOND_TLB_DYNAMIC_LB: u16 = 27;
pub const IFLA_BOND_PEER_NOTIF_DELAY: u16 = 28;
pub const IFLA_BOND_AD_LACP_ACTIVE: u16 = 29;
pub const IFLA_BOND_MISSED_MAX: u16 = 30;
pub const IFLA_BOND_NS_IP6_TARGET: u16 = 31;
pub const IFLA_BOND_COUPLED_CONTROL: u16 = 32;
pub const IFLA_BOND_BROADCAST_NEIGH: u16 = 33;
pub const IFLA_BOND_LACP_STRICT: u16 = 34;

// Nested in IFLA_BOND_AD_INFO.
pub const IFLA_BOND_AD_INFO_AGGREGATOR: u16 = 1;
pub const IFLA_BOND_AD_INFO_NUM_PORTS: u16 = 2;
pub const IFLA_BOND_AD_INFO_ACTOR_KEY: u16 = 3;
pub const IFLA_BOND_AD_INFO_PARTNER_KEY: u16 = 4;
pub const IFLA_BOND_AD_INFO_PARTNER_MAC: u16 = 5;

// Bond slave attributes (IFLA_INFO_SLAVE_DATA of slave kind "bond").
pub const IFLA_BOND_SLAVE_STATE: u16 = 1;
pub const IFLA_BOND_SLAVE_MII_STATUS: u16 = 2;
pub const IFLA_BOND_SLAVE_LINK_FAILURE_COUNT: u16 = 3;
pub const IFLA_BOND_SLAVE_PERM_HWADDR: u16 = 4;
pub const IFLA_BOND_SLAVE_QUEUE_ID: u16 = 5;
pub const IFLA_BOND_SLAVE_AD_AGGREGATOR_ID: u16 = 6;
pub const IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE: u16 = 7;
pub const IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE: u16 = 8;
pub const IFLA_BOND_SLAVE_PRIO: u16 = 9;
pub const IFLA_BOND_SLAVE_ACTOR_PORT_PRIO: u16 = 10;
pub const IFLA_BOND_SLAVE_AD_CHURN_ACTOR_STATE: u16 = 11;
pub const IFLA_BOND_SLAVE_AD_CHURN_PARTNER_STATE: u16 = 12;

// MACVLAN / MACVTAP attributes.
pub const IFLA_MACVLAN_MODE: u16 = 1;
pub const IFLA_MACVLAN_FLAGS: u16 = 2;
pub const IFLA_MACVLAN_MACADDR_MODE: u16 = 3;
pub const IFLA_MACVLAN_MACADDR: u16 = 4;
pub const IFLA_MACVLAN_MACADDR_DATA: u16 = 5;
pub const IFLA_MACVLAN_MACADDR_COUNT: u16 = 6;
pub const IFLA_MACVLAN_BC_QUEUE_LEN: u16 = 7;
pub const IFLA_MACVLAN_BC_QUEUE_LEN_USED: u16 = 8;
pub const IFLA_MACVLAN_BC_CUTOFF: u16 = 9;

// IFLA_MACVLAN_MACADDR_MODE values.
pub const MACVLAN_MACADDR_ADD: u32 = 0;
pub const MACVLAN_MACADDR_DEL: u32 = 1;
pub const MACVLAN_MACADDR_FLUSH: u32 = 2;
pub const MACVLAN_MACADDR_SET: u32 = 3;

// IPVLAN / IPVTAP attributes.
pub const IFLA_IPVLAN_MODE: u16 = 1;
pub const IFLA_IPVLAN_FLAGS: u16 = 2;

// VRF attributes, and the attribute of a link enslaved to a VRF.
pub const IFLA_VRF_TABLE: u16 = 1;
pub const IFLA_VRF_PORT_TABLE: u16 = 1;

// VXLAN attributes not defined in nl.zig.
pub const IFLA_VXLAN_COLLECT_METADATA: u16 = 25;
pub const IFLA_VXLAN_LABEL_POLICY: u16 = 32;
pub const IFLA_VXLAN_RESERVED_BITS: u16 = 33;
pub const IFLA_VXLAN_MC_ROUTE: u16 = 34;

// Geneve attributes.
pub const IFLA_GENEVE_ID: u16 = 1;
pub const IFLA_GENEVE_REMOTE: u16 = 2;
pub const IFLA_GENEVE_TTL: u16 = 3;
pub const IFLA_GENEVE_TOS: u16 = 4;
pub const IFLA_GENEVE_PORT: u16 = 5;
pub const IFLA_GENEVE_COLLECT_METADATA: u16 = 6;
pub const IFLA_GENEVE_REMOTE6: u16 = 7;
pub const IFLA_GENEVE_UDP_CSUM: u16 = 8;
pub const IFLA_GENEVE_UDP_ZERO_CSUM6_TX: u16 = 9;
pub const IFLA_GENEVE_UDP_ZERO_CSUM6_RX: u16 = 10;
pub const IFLA_GENEVE_LABEL: u16 = 11;
pub const IFLA_GENEVE_TTL_INHERIT: u16 = 12;
pub const IFLA_GENEVE_DF: u16 = 13;
pub const IFLA_GENEVE_INNER_PROTO_INHERIT: u16 = 14;
pub const IFLA_GENEVE_PORT_RANGE: u16 = 15;
pub const IFLA_GENEVE_GRO_HINT: u16 = 16;
pub const IFLA_GENEVE_LOCAL: u16 = 17;
pub const IFLA_GENEVE_LOCAL6: u16 = 18;

// IP tunnel attributes, shared by ipip, sit and ip6tnl.
pub const IFLA_IPTUN_LINK: u16 = 1;
pub const IFLA_IPTUN_LOCAL: u16 = 2;
pub const IFLA_IPTUN_REMOTE: u16 = 3;
pub const IFLA_IPTUN_TTL: u16 = 4;
pub const IFLA_IPTUN_TOS: u16 = 5;
pub const IFLA_IPTUN_ENCAP_LIMIT: u16 = 6;
pub const IFLA_IPTUN_FLOWINFO: u16 = 7;
pub const IFLA_IPTUN_FLAGS: u16 = 8;
pub const IFLA_IPTUN_PROTO: u16 = 9;
pub const IFLA_IPTUN_PMTUDISC: u16 = 10;
pub const IFLA_IPTUN_6RD_PREFIX: u16 = 11;
pub const IFLA_IPTUN_6RD_RELAY_PREFIX: u16 = 12;
pub const IFLA_IPTUN_6RD_PREFIXLEN: u16 = 13;
pub const IFLA_IPTUN_6RD_RELAY_PREFIXLEN: u16 = 14;
pub const IFLA_IPTUN_ENCAP_TYPE: u16 = 15;
pub const IFLA_IPTUN_ENCAP_FLAGS: u16 = 16;
pub const IFLA_IPTUN_ENCAP_SPORT: u16 = 17;
pub const IFLA_IPTUN_ENCAP_DPORT: u16 = 18;
pub const IFLA_IPTUN_COLLECT_METADATA: u16 = 19;
pub const IFLA_IPTUN_FWMARK: u16 = 20;

// Tunnel encapsulation types and flags (iptun_encap_type, gre_encap_type, ...).
pub const TUNNEL_ENCAP_NONE: u16 = 0;
pub const TUNNEL_ENCAP_FOU: u16 = 1;
pub const TUNNEL_ENCAP_GUE: u16 = 2;
pub const TUNNEL_ENCAP_MPLS: u16 = 3;
pub const TUNNEL_ENCAP_FLAG_CSUM: u16 = 1;
pub const TUNNEL_ENCAP_FLAG_CSUM6: u16 = 2;
pub const TUNNEL_ENCAP_FLAG_REMCSUM: u16 = 4;

// ip6tnl flags (iptun_flags, gre_tnl_flags).
pub const IP6_TNL_F_IGN_ENCAP_LIMIT: u32 = 1;
pub const IP6_TNL_F_USE_ORIG_TCLASS: u32 = 2;
pub const IP6_TNL_F_USE_ORIG_FLOWLABEL: u32 = 4;
pub const IP6_TNL_F_MIP6_DEV: u32 = 8;
pub const IP6_TNL_F_RCV_DSCP_COPY: u32 = 16;
pub const IP6_TNL_F_USE_ORIG_FWMARK: u32 = 32;
pub const IP6_TNL_F_ALLOW_LOCAL_REMOTE: u32 = 64;

// VTI attributes.
pub const IFLA_VTI_LINK: u16 = 1;
pub const IFLA_VTI_IKEY: u16 = 2;
pub const IFLA_VTI_OKEY: u16 = 3;
pub const IFLA_VTI_LOCAL: u16 = 4;
pub const IFLA_VTI_REMOTE: u16 = 5;
pub const IFLA_VTI_FWMARK: u16 = 6;

// GRE attributes not defined in nl.zig.
pub const IFLA_GRE_FWMARK: u16 = 20;
pub const IFLA_GRE_ERSPAN_INDEX: u16 = 21;
pub const IFLA_GRE_ERSPAN_VER: u16 = 22;
pub const IFLA_GRE_ERSPAN_DIR: u16 = 23;
pub const IFLA_GRE_ERSPAN_HWID: u16 = 24;

// GRE header flag: sequence numbers. ERSPAN requires it in gre_oflags.
pub const GRE_SEQ: u16 = 0x1000;

// GTP attributes and roles.
pub const IFLA_GTP_FD0: u16 = 1;
pub const IFLA_GTP_FD1: u16 = 2;
pub const IFLA_GTP_PDP_HASHSIZE: u16 = 3;
pub const IFLA_GTP_ROLE: u16 = 4;
pub const IFLA_GTP_CREATE_SOCKETS: u16 = 5;
pub const IFLA_GTP_RESTART_COUNT: u16 = 6;
pub const IFLA_GTP_LOCAL: u16 = 7;
pub const IFLA_GTP_LOCAL6: u16 = 8;
pub const GTP_ROLE_GGSN: u16 = 0;
pub const GTP_ROLE_SGSN: u16 = 1;

// XFRM interface attributes.
pub const IFLA_XFRM_LINK: u16 = 1;
pub const IFLA_XFRM_IF_ID: u16 = 2;
pub const IFLA_XFRM_COLLECT_METADATA: u16 = 3;

// IPoIB attributes.
pub const IFLA_IPOIB_PKEY: u16 = 1;
pub const IFLA_IPOIB_MODE: u16 = 2;
pub const IFLA_IPOIB_UMCAST: u16 = 3;

// Bare UDP attributes.
pub const IFLA_BAREUDP_PORT: u16 = 1;
pub const IFLA_BAREUDP_ETHERTYPE: u16 = 2;
pub const IFLA_BAREUDP_SRCPORT_MIN: u16 = 3;
pub const IFLA_BAREUDP_MULTIPROTO_MODE: u16 = 4;

// HSR / PRP attributes.
pub const IFLA_HSR_SLAVE1: u16 = 1;
pub const IFLA_HSR_SLAVE2: u16 = 2;
pub const IFLA_HSR_MULTICAST_SPEC: u16 = 3;
pub const IFLA_HSR_SUPERVISION_ADDR: u16 = 4;
pub const IFLA_HSR_SEQ_NR: u16 = 5;
pub const IFLA_HSR_VERSION: u16 = 6;
pub const IFLA_HSR_PROTOCOL: u16 = 7;
pub const IFLA_HSR_INTERLINK: u16 = 8;

// CAN attributes.
pub const IFLA_CAN_BITTIMING: u16 = 1;
pub const IFLA_CAN_BITTIMING_CONST: u16 = 2;
pub const IFLA_CAN_CLOCK: u16 = 3;
pub const IFLA_CAN_STATE: u16 = 4;
pub const IFLA_CAN_CTRLMODE: u16 = 5;
pub const IFLA_CAN_RESTART_MS: u16 = 6;
pub const IFLA_CAN_RESTART: u16 = 7;
pub const IFLA_CAN_BERR_COUNTER: u16 = 8;
pub const IFLA_CAN_DATA_BITTIMING: u16 = 9;
pub const IFLA_CAN_DATA_BITTIMING_CONST: u16 = 10;
pub const IFLA_CAN_TERMINATION: u16 = 11;
pub const IFLA_CAN_TERMINATION_CONST: u16 = 12;
pub const IFLA_CAN_BITRATE_CONST: u16 = 13;
pub const IFLA_CAN_DATA_BITRATE_CONST: u16 = 14;
pub const IFLA_CAN_BITRATE_MAX: u16 = 15;
pub const IFLA_CAN_TDC: u16 = 16;
pub const IFLA_CAN_XL_DATA_BITTIMING: u16 = 18;
pub const IFLA_CAN_XL_DATA_BITTIMING_CONST: u16 = 19;
pub const IFLA_CAN_XL_DATA_BITRATE_CONST: u16 = 20;
pub const IFLA_CAN_XL_TDC: u16 = 21;
pub const IFLA_CAN_XL_PWM: u16 = 22;

// CAN controller states and control mode bits.
pub const CAN_STATE_ERROR_ACTIVE: u32 = 0;
pub const CAN_STATE_ERROR_WARNING: u32 = 1;
pub const CAN_STATE_ERROR_PASSIVE: u32 = 2;
pub const CAN_STATE_BUS_OFF: u32 = 3;
pub const CAN_STATE_STOPPED: u32 = 4;
pub const CAN_STATE_SLEEPING: u32 = 5;
pub const CAN_CTRLMODE_LOOPBACK: u32 = 1;
pub const CAN_CTRLMODE_LISTENONLY: u32 = 2;
pub const CAN_CTRLMODE_3_SAMPLES: u32 = 4;
pub const CAN_CTRLMODE_ONE_SHOT: u32 = 8;
pub const CAN_CTRLMODE_BERR_REPORTING: u32 = 16;
pub const CAN_CTRLMODE_FD: u32 = 32;
pub const CAN_CTRLMODE_PRESUME_ACK: u32 = 64;
pub const CAN_CTRLMODE_FD_NON_ISO: u32 = 128;
pub const CAN_CTRLMODE_CC_LEN8_DLC: u32 = 256;
pub const CAN_CTRLMODE_TDC_AUTO: u32 = 512;
pub const CAN_CTRLMODE_TDC_MANUAL: u32 = 1024;
pub const CAN_CTRLMODE_RESTRICTED: u32 = 2048;
pub const CAN_CTRLMODE_XL: u32 = 4096;
pub const CAN_CTRLMODE_XL_TDC_AUTO: u32 = 8192;
pub const CAN_CTRLMODE_XL_TDC_MANUAL: u32 = 16384;
pub const CAN_CTRLMODE_XL_TMS: u32 = 32768;

// SR-IOV virtual function attributes: IFLA_VFINFO_LIST holds IFLA_VF_INFO
// entries, each a set of IFLA_VF_* attributes.
pub const IFLA_VF_INFO: u16 = 1;
pub const IFLA_VF_MAC: u16 = 1;
pub const IFLA_VF_VLAN: u16 = 2;
pub const IFLA_VF_TX_RATE: u16 = 3;
pub const IFLA_VF_SPOOFCHK: u16 = 4;
pub const IFLA_VF_LINK_STATE: u16 = 5;
pub const IFLA_VF_RATE: u16 = 6;
pub const IFLA_VF_RSS_QUERY_EN: u16 = 7;
pub const IFLA_VF_STATS: u16 = 8;
pub const IFLA_VF_TRUST: u16 = 9;
pub const IFLA_VF_IB_NODE_GUID: u16 = 10;
pub const IFLA_VF_IB_PORT_GUID: u16 = 11;
pub const IFLA_VF_VLAN_LIST: u16 = 12;
pub const IFLA_VF_BROADCAST: u16 = 13;

// Nested in IFLA_VF_VLAN_LIST.
pub const IFLA_VF_VLAN_INFO: u16 = 1;

// Nested in IFLA_VF_STATS.
pub const IFLA_VF_STATS_RX_PACKETS: u16 = 0;
pub const IFLA_VF_STATS_TX_PACKETS: u16 = 1;
pub const IFLA_VF_STATS_RX_BYTES: u16 = 2;
pub const IFLA_VF_STATS_TX_BYTES: u16 = 3;
pub const IFLA_VF_STATS_BROADCAST: u16 = 4;
pub const IFLA_VF_STATS_MULTICAST: u16 = 5;
pub const IFLA_VF_STATS_RX_DROPPED: u16 = 7;
pub const IFLA_VF_STATS_TX_DROPPED: u16 = 8;

// IFLA_VF_LINK_STATE values.
pub const IFLA_VF_LINK_STATE_AUTO: u32 = 0;
pub const IFLA_VF_LINK_STATE_ENABLE: u32 = 1;
pub const IFLA_VF_LINK_STATE_DISABLE: u32 = 2;

pub const LinkAddError = error{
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
    // The attributes cannot be expressed as a valid request.
    InvalidArgument,
    // An interface name longer than IFNAMSIZ-1 bytes.
    NameTooLong,
    // Opening /dev/net/tun failed (TUN/TAP creation).
    TunOpenFailed,
    // A TUN/TAP ioctl was rejected by the kernel.
    TunIoctlFailed,
    LinkNotFound,
    // The attributes do not fit the request buffer.
    RequestTooLarge,
};

pub const LinkError = LinkAddError;

// linkAdd adds a new link device.
// Equivalent to: `ip link add $link`
//
// The kernel ignores an alias and an XDP program in a creation request and
// cannot bring up a veth or netkit peer in it, so linkAdd applies these with
// further requests. That takes a way to find the link again: an alias or an
// XDP program needs a link in the current namespace with an index or a full
// name (not a template such as "veth%d"), or the call fails with
// error.InvalidArgument. When a further request fails, the new link is
// deleted again.
//
// TUN/TAP devices are not created over netlink: they go through
// linkAddTuntap, and the queue file descriptors are closed afterwards, so the
// device must be persistent. The generic attributes are applied afterwards,
// except index, parent_index and the queue counts, which such a device cannot
// be given. Call linkAddTuntap directly to keep the descriptors or to read
// back a kernel-chosen name.
pub fn linkAdd(sock: *nl.NetlinkSocket, attrs: *const types.LinkAttrs) LinkAddError!void {
    if (attrs.link_type == .tuntap) return addTuntapLink(sock, attrs);

    const findable = attrs.namespace == null and (attrs.index > 0 or isFullName(attrs.getName()));
    const sets_xdp = if (attrs.xdp) |xdp| (xdp.fd orelse -1) >= 0 else false;
    const extras = attrs.alias_len > 0 or sets_xdp;
    if (extras and !findable) return error.InvalidArgument;

    const peer_up = switch (attrs.link_type) {
        .veth, .netkit => if (attrs.peer) |peer| peer.up else false,
        else => false,
    };
    const peer_name: []const u8 = if (attrs.peer) |*peer| peer.getName() else "";
    if (peer_up) {
        if (attrs.peer.?.namespace != null) return error.InvalidArgument;
        if (!isFullName(peer_name) and !findable) return error.InvalidArgument;
    }

    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_CREATE | nl.NLM_F_EXCL | nl.NLM_F_ACK);
    try buildLinkAddRequest(&req, attrs);
    try req.executeDiscard(sock);

    // Deleting either end of a pair deletes both.
    errdefer if (findable)
        discardLink(sock, attrs.index, attrs.getName())
    else
        discardLink(sock, 0, peer_name);

    if (extras) {
        var set = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
        const w = putLinkSelector(&set, attrs.index, attrs.getName());
        if (attrs.alias_len > 0) w.put(nl.IFLA_IFALIAS, attrs.getAlias());
        putXdp(w, attrs.xdp);
        try set.executeDiscard(sock);
    }

    if (peer_up) {
        const peer_index = if (isFullName(peer_name))
            (try linkByName(sock, peer_name)).index
        else
            (try getLink(sock, attrs.index, attrs.getName())).parent_index;
        try linkSetUp(sock, peer_index);
    }
}

// Whether `name` is the name a link will have, rather than empty or a
// template the kernel fills in.
fn isFullName(name: []const u8) bool {
    return name.len > 0 and std.mem.indexOfScalar(u8, name, '%') == null;
}

// Start `req` with an ifinfomsg that selects a link by index, or else by name.
fn putLinkSelector(req: *nl.NetlinkRequest, index: i32, name: []const u8) Writer {
    const msg = nl.IfInfoMsg{ .family = nl.FAMILY_ALL, .index = index };
    req.addData(std.mem.asBytes(&msg));
    const w = Writer{ .req = req };
    if (index == 0) w.putString(nl.IFLA_IFNAME, name);
    return w;
}

// Delete a link whose setup failed, keeping what the socket recorded about
// that failure. Nothing more can be done when the deletion fails too.
fn discardLink(sock: *nl.NetlinkSocket, index: i32, name: []const u8) void {
    const last_errno = sock.last_errno;
    const extack_buf = sock.extack_buf;
    const extack_len = sock.extack_len;

    var req = nl.NetlinkRequest.init(nl.RTM_DELLINK, nl.NLM_F_ACK);
    _ = putLinkSelector(&req, index, name);
    req.executeDiscard(sock) catch {};

    sock.last_errno = last_errno;
    sock.extack_buf = extack_buf;
    sock.extack_len = extack_len;
}

fn addTuntapLink(sock: *nl.NetlinkSocket, attrs: *const types.LinkAttrs) LinkAddError!void {
    var tuntap = attrs.*;

    // What is left to do over netlink once the device exists.
    var settings = attrs.*;
    settings.link_type = .device;
    settings.index = 0;
    settings.setName("");
    settings.parent_index = 0;
    settings.num_tx_queues = 0;
    settings.num_rx_queues = 0;
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    try buildLinkRequest(&req, &settings, .modify);
    if (req.data_len == @sizeOf(nl.IfInfoMsg) and attrs.flags & settable_flags == 0) {
        return linkAddTuntap(&tuntap, null);
    }

    // Without IFF_TUN_EXCL the kernel attaches to an existing device, which
    // must then survive a failure below.
    var existed = false;
    if (isFullName(attrs.getName())) {
        if (linkByName(sock, attrs.getName())) |_| {
            existed = true;
        } else |err| {
            if (err != error.LinkNotFound) return err;
            sock.last_errno = 0;
            sock.extack_len = 0;
        }
    }

    try linkAddTuntap(&tuntap, null);
    errdefer if (!existed) discardLink(sock, 0, tuntap.getName());

    settings.index = (try linkByName(sock, tuntap.getName())).index;
    req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    try buildLinkRequest(&req, &settings, .modify);
    try req.executeDiscard(sock);
}

// linkModify changes an existing link, found by its index or else by its
// name, to match `attrs`: every attribute linkAdd would send is applied.
// Not every link type can change every attribute after creation, and the
// kernel refuses a request that tries. Attributes that are fixed at creation
// are left out where they cannot be told from a default: the mode, scrubbing,
// headroom and tailroom of a netkit pair, and unset peer, VRF, GTP and bareudp
// settings.
// Equivalent to: `ip link set $link ...` / `ip link change $link type ...`
pub fn linkModify(sock: *nl.NetlinkSocket, attrs: *const types.LinkAttrs) LinkAddError!void {
    // TUN/TAP devices are configured through /dev/net/tun, not netlink.
    if (attrs.link_type == .tuntap) return error.InvalidArgument;

    // Without either, the kernel would change every link of `attrs.group`.
    if (attrs.index == 0 and attrs.name_len == 0) return error.InvalidArgument;

    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);
    try buildLinkRequest(&req, attrs, .modify);
    return req.executeDiscard(sock);
}

// Writer appends attributes straight to a request, so nested attributes need
// no intermediate buffer. An attribute that does not fit marks the request as
// overflowed; from then on nothing more is written.
const Writer = struct {
    req: *nl.NetlinkRequest,

    // Reserve `len` zeroed bytes plus alignment padding.
    fn reserve(self: Writer, len: usize) ?[]u8 {
        const req = self.req;
        const aligned = (len + 3) & ~@as(usize, 3);
        if (req.overflowed or aligned > req.data_buf.len - req.data_len) {
            req.overflowed = true;
            return null;
        }
        const buf = req.data_buf[req.data_len..][0..aligned];
        @memset(buf, 0);
        req.data_len += @intCast(aligned);
        return buf;
    }

    fn put(self: Writer, attr_type: u16, data: []const u8) void {
        const len = @sizeOf(nl.RtAttrHdr) + data.len;
        const buf = self.reserve(len) orelse return;
        std.mem.writeInt(u16, buf[0..2], @intCast(len), native_endian);
        std.mem.writeInt(u16, buf[2..4], attr_type, native_endian);
        @memcpy(buf[4..][0..data.len], data);
    }

    // A string with its terminating zero.
    fn putString(self: Writer, attr_type: u16, text: []const u8) void {
        const len = @sizeOf(nl.RtAttrHdr) + text.len + 1;
        const buf = self.reserve(len) orelse return;
        std.mem.writeInt(u16, buf[0..2], @intCast(len), native_endian);
        std.mem.writeInt(u16, buf[2..4], attr_type, native_endian);
        @memcpy(buf[4..][0..text.len], text);
    }

    // Payload bytes that are not an attribute, such as the ifinfomsg that
    // starts a peer description.
    fn raw(self: Writer, data: []const u8) void {
        const buf = self.reserve(data.len) orelse return;
        @memcpy(buf[0..data.len], data);
    }

    // Open a nested attribute; everything written until the matching end()
    // becomes its payload.
    fn begin(self: Writer, attr_type: u16) ?u32 {
        const start = self.req.data_len;
        const buf = self.reserve(@sizeOf(nl.RtAttrHdr)) orelse return null;
        std.mem.writeInt(u16, buf[2..4], attr_type, native_endian);
        return start;
    }

    fn end(self: Writer, start: ?u32) void {
        const s = start orelse return;
        if (self.req.overflowed) return;
        const len: u16 = @intCast(self.req.data_len - s);
        std.mem.writeInt(u16, self.req.data_buf[s..][0..2], len, native_endian);
    }

    // Like end(), but removes the attribute again when nothing was nested.
    fn endOrDrop(self: Writer, start: ?u32) void {
        const s = start orelse return;
        if (self.req.overflowed) return;
        if (self.req.data_len == s + @sizeOf(nl.RtAttrHdr)) {
            self.req.data_len = s;
            return;
        }
        self.end(start);
    }

    fn flag(self: Writer, attr_type: u16) void {
        self.put(attr_type, &.{});
    }

    fn u8v(self: Writer, attr_type: u16, v: u8) void {
        self.put(attr_type, &.{v});
    }

    fn u16v(self: Writer, attr_type: u16, v: u16) void {
        self.put(attr_type, &nl.uint16Attr(v));
    }

    fn u32v(self: Writer, attr_type: u16, v: u32) void {
        self.put(attr_type, &nl.uint32Attr(v));
    }

    fn be16(self: Writer, attr_type: u16, v: u16) void {
        self.put(attr_type, &nl.uint16AttrBE(v));
    }

    fn be32(self: Writer, attr_type: u16, v: u32) void {
        self.put(attr_type, &nl.uint32AttrBE(v));
    }

    // An address under the IPv4 or the IPv6 attribute type, by its family.
    fn ip(self: Writer, attr_v4: u16, attr_v6: u16, addr: ?nl.Address) void {
        const a = addr orelse return;
        switch (a) {
            .v4 => |b| self.put(attr_v4, &b),
            .v6 => |b| self.put(attr_v6, &b),
        }
    }
};

// How a field travels in its attribute.
const Wire = enum { u8, u16, u32, u64, be16, be32, flag, mac };

// Field ties a struct field to the attribute that carries it. Tables of
// fields drive both the encoder and the decoder of a link kind.
const Field = struct {
    name: []const u8,
    attr: u16,
    wire: Wire,
    // Reported by the kernel but never sent.
    read_only: bool = false,
};

fn rw(comptime name: []const u8, attr: u16, wire: Wire) Field {
    return .{ .name = name, .attr = attr, .wire = wire };
}

fn ro(comptime name: []const u8, attr: u16, wire: Wire) Field {
    return .{ .name = name, .attr = attr, .wire = wire, .read_only = true };
}

// Send the fields of `source` listed in `table`. An optional is sent unless
// null, a boolean when true and an integer when non-zero.
fn putFields(w: Writer, source: anytype, comptime table: []const Field) void {
    inline for (table) |field| {
        if (!field.read_only) {
            const value = @field(source, field.name);
            switch (@typeInfo(@TypeOf(value))) {
                .optional => if (value) |v| putValue(w, field.attr, field.wire, v),
                .bool => if (value) putValue(w, field.attr, field.wire, value),
                .int => if (value != 0) putValue(w, field.attr, field.wire, value),
                else => @compileError("unsupported field type for " ++ field.name),
            }
        }
    }
}

fn putValue(w: Writer, attr: u16, comptime wire: Wire, value: anytype) void {
    if (wire == .flag) return w.flag(attr);
    if (wire == .mac) return w.put(attr, &value);
    const int: u64 = switch (@typeInfo(@TypeOf(value))) {
        .bool => @intFromBool(value),
        .@"enum" => @backingInt(value),
        .int => value,
        else => @compileError("unsupported value type"),
    };
    switch (wire) {
        .u8 => w.u8v(attr, @truncate(int)),
        .u16 => w.u16v(attr, @truncate(int)),
        .u32 => w.u32v(attr, @truncate(int)),
        .u64 => w.put(attr, std.mem.asBytes(&int)),
        .be16 => w.be16(attr, @truncate(int)),
        .be32 => w.be32(attr, @truncate(int)),
        .flag, .mac => unreachable,
    }
}

// Decode the attributes in `data` that `table` lists into `target`.
// Attributes shorter than their wire type are ignored.
fn parseFields(data: []const u8, target: anytype, comptime table: []const Field) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        inline for (table) |field| {
            if (attr.type_ == field.attr) readField(&@field(target, field.name), field.wire, attr.data);
        }
    }
}

fn readField(ptr: anytype, comptime wire: Wire, data: []const u8) void {
    const T = @typeInfo(@TypeOf(ptr)).pointer.child;
    const Base = switch (@typeInfo(T)) {
        .optional => |o| o.child,
        else => T,
    };
    if (wire == .flag) {
        ptr.* = true;
        return;
    }
    if (wire == .mac) {
        if (data.len >= 6) ptr.* = data[0..6].*;
        return;
    }
    const int: u64 = switch (wire) {
        .u8 => if (data.len >= 1) data[0] else return,
        .u16 => if (data.len >= 2) std.mem.readInt(u16, data[0..2], native_endian) else return,
        .u32 => if (data.len >= 4) std.mem.readInt(u32, data[0..4], native_endian) else return,
        .u64 => if (data.len >= 8) std.mem.readInt(u64, data[0..8], native_endian) else return,
        .be16 => if (data.len >= 2) std.mem.readInt(u16, data[0..2], .big) else return,
        .be32 => if (data.len >= 4) std.mem.readInt(u32, data[0..4], .big) else return,
        .flag, .mac => unreachable,
    };
    ptr.* = switch (@typeInfo(Base)) {
        .bool => int != 0,
        .@"enum" => @as(Base, @fromBackingInt(@as(@TypeOf(@backingInt(@as(Base, undefined))), @truncate(int)))),
        .int => @as(Base, @truncate(int)),
        else => @compileError("unsupported field type"),
    };
}

// Interface flags that can be set when a link is created.
const settable_flags = nl.IFF_UP | nl.IFF_BROADCAST | nl.IFF_LOOPBACK | nl.IFF_POINTOPOINT | nl.IFF_MULTICAST;

// Fill `req` with the RTM_NEWLINK payload describing `attrs`.
//
// A non-zero index is sent in the header: on creation it requests that
// index, on modification it selects the link. Of `flags`, the bits a link
// can be created with (up, broadcast, loopback, point-to-point, multicast)
// are applied. A non-zero master_index enslaves the link in the same request.
pub fn buildLinkAddRequest(req: *nl.NetlinkRequest, attrs: *const types.LinkAttrs) LinkAddError!void {
    return buildLinkRequest(req, attrs, .create);
}

const Purpose = enum { create, modify };

fn buildLinkRequest(req: *nl.NetlinkRequest, attrs: *const types.LinkAttrs, purpose: Purpose) LinkAddError!void {
    if (attrs.name_truncated or attrs.name_len >= nl.IFNAMSIZ) return error.NameTooLong;
    if (attrs.peer) |peer| {
        if (peer.name_truncated or peer.name_len >= nl.IFNAMSIZ) return error.NameTooLong;
    }
    if (purpose == .create) switch (attrs.link_type) {
        // These kinds only exist on top of another device.
        .ipvlan, .ipvtap, .ipoib => if (attrs.parent_index == 0) return error.InvalidArgument,
        else => {},
    };

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = attrs.index,
        .flags = attrs.flags & settable_flags,
        .change = attrs.flags & settable_flags,
    };
    req.addData(std.mem.asBytes(&msg));

    const w = Writer{ .req = req };

    if (attrs.parent_index != 0) w.u32v(nl.IFLA_LINK, @bitCast(attrs.parent_index));

    if (attrs.name_len > 0) w.putString(nl.IFLA_IFNAME, attrs.getName());
    if (attrs.alias_len > 0) w.put(nl.IFLA_IFALIAS, attrs.getAlias());
    if (attrs.mtu > 0) w.u32v(nl.IFLA_MTU, attrs.mtu);
    if (attrs.tx_qlen >= 0) w.u32v(nl.IFLA_TXQLEN, @bitCast(attrs.tx_qlen));
    if (attrs.num_tx_queues > 0) w.u32v(nl.IFLA_NUM_TX_QUEUES, attrs.num_tx_queues);
    if (attrs.num_rx_queues > 0) w.u32v(nl.IFLA_NUM_RX_QUEUES, attrs.num_rx_queues);
    if (attrs.hardware_addr) |hw| w.put(nl.IFLA_ADDRESS, &hw);
    if (attrs.gso_max_segs > 0) w.u32v(nl.IFLA_GSO_MAX_SEGS, attrs.gso_max_segs);
    if (attrs.gso_max_size > 0) w.u32v(nl.IFLA_GSO_MAX_SIZE, attrs.gso_max_size);
    if (attrs.gro_max_size > 0) w.u32v(nl.IFLA_GRO_MAX_SIZE, attrs.gro_max_size);
    if (attrs.gso_ipv4_max_size > 0) w.u32v(nl.IFLA_GSO_IPV4_MAX_SIZE, attrs.gso_ipv4_max_size);
    if (attrs.gro_ipv4_max_size > 0) w.u32v(nl.IFLA_GRO_IPV4_MAX_SIZE, attrs.gro_ipv4_max_size);
    if (attrs.group > 0) w.u32v(nl.IFLA_GROUP, attrs.group);
    if (attrs.master_index != 0) w.u32v(nl.IFLA_MASTER, @bitCast(attrs.master_index));
    putNamespace(w, attrs.namespace);

    putXdp(w, attrs.xdp);

    // Link info (type-specific)
    if (attrs.link_type != .device) try putLinkInfo(w, attrs, purpose);

    if (req.overflowed) return error.RequestTooLarge;
}

fn putXdp(w: Writer, xdp: ?types.LinkXdp) void {
    const x = xdp orelse return;
    const fd = x.fd orelse return;
    const nest = w.begin(nl.IFLA_XDP | nl.NLA_F_NESTED);
    w.u32v(nl.IFLA_XDP_FD, @bitCast(fd));
    if (x.flags != 0) w.u32v(nl.IFLA_XDP_FLAGS, x.flags);
    w.end(nest);
}

fn putNamespace(w: Writer, namespace: ?types.LinkNamespace) void {
    const ns = namespace orelse return;
    switch (ns) {
        .pid => |pid| w.u32v(nl.IFLA_NET_NS_PID, pid),
        .fd => |fd| w.u32v(nl.IFLA_NET_NS_FD, @bitCast(fd)),
    }
}

// The kernel kind name for a link. GRE, ERSPAN and VTI tunnels with an IPv6
// endpoint use separate kinds, and a generic link names its own.
pub fn kindName(attrs: *const types.LinkAttrs) []const u8 {
    const gre_v6 = isV6(attrs.gre_local) or isV6(attrs.gre_remote);
    return switch (attrs.link_type) {
        .gretap => if (gre_v6) "ip6gretap" else "gretap",
        .gretun => if (gre_v6) "ip6gre" else "gre",
        .erspan => if (gre_v6) "ip6erspan" else "erspan",
        .vti => if (isV6(attrs.vti_local) or isV6(attrs.vti_remote)) "vti6" else "vti",
        .generic => attrs.getKind(),
        else => attrs.link_type.toString(),
    };
}

fn isV6(addr: ?nl.Address) bool {
    return if (addr) |a| a == .v6 else false;
}

// IFLA_LINKINFO: the kind name and, for kinds that have any, the nested
// type-specific attributes.
fn putLinkInfo(w: Writer, attrs: *const types.LinkAttrs, purpose: Purpose) LinkAddError!void {
    const creating = purpose == .create;
    const kind = kindName(attrs);
    if (kind.len == 0) return error.InvalidArgument;

    const info = w.begin(nl.IFLA_LINKINFO | nl.NLA_F_NESTED);
    w.put(nl.IFLA_INFO_KIND, kind);

    const data = w.begin(nl.IFLA_INFO_DATA | nl.NLA_F_NESTED);
    switch (attrs.link_type) {
        .vlan => putVlanData(w, attrs),
        .veth => if (creating or attrs.peer != null) putVethData(w, attrs),
        .bridge => putFields(w, attrs, &bridge_fields),
        .bond => putBondData(w, attrs),
        .macvlan, .macvtap => putMacvlanData(w, attrs),
        .ipvlan, .ipvtap => putFields(w, attrs, &ipvlan_fields),
        .vxlan => putVxlanData(w, attrs),
        .geneve => putGeneveData(w, attrs),
        .gretap, .gretun, .erspan => {
            var buf: [512]u8 = undefined;
            var len = buildGreData(&buf, attrs);
            if (attrs.link_type == .erspan) len = buildErspanData(&buf, len, attrs);
            w.raw(buf[0..len]);
        },
        .iptun, .sit, .ip6tnl => try putIptunData(w, attrs),
        .vti => putVtiData(w, attrs),
        .vrf => if (creating or attrs.vrf_table != 0) w.u32v(IFLA_VRF_TABLE, attrs.vrf_table),
        .netkit => {
            var buf: [512]u8 = undefined;
            const len = try buildNetkitData(&buf, attrs, purpose);
            w.raw(buf[0..len]);
        },
        .gtp => putGtpData(w, attrs, purpose),
        .xfrm => {
            if (attrs.parent_index != 0) w.u32v(IFLA_XFRM_LINK, @bitCast(attrs.parent_index));
            if (attrs.xfrm_if_id != 0) w.u32v(IFLA_XFRM_IF_ID, attrs.xfrm_if_id);
        },
        .ipoib => {
            w.u16v(IFLA_IPOIB_PKEY, attrs.ipoib_pkey);
            w.u16v(IFLA_IPOIB_MODE, @backingInt(attrs.ipoib_mode));
            w.u16v(IFLA_IPOIB_UMCAST, attrs.ipoib_umcast);
        },
        .bareudp => {
            if (creating or attrs.bareudp_port != 0) w.be16(IFLA_BAREUDP_PORT, attrs.bareudp_port);
            if (creating or attrs.bareudp_ethertype != 0) w.be16(IFLA_BAREUDP_ETHERTYPE, attrs.bareudp_ethertype);
            putFields(w, attrs, &bareudp_fields);
        },
        .hsr => putFields(w, attrs, &hsr_fields),
        else => {},
    }
    w.endOrDrop(data);

    // Some kinds refuse a request that names them without their attributes,
    // and a change without any does not need the kind.
    if (purpose == .modify and !w.req.overflowed and w.req.data_len == data.?) {
        w.req.data_len = info.?;
        return;
    }
    w.end(info);
}

fn putVlanData(w: Writer, attrs: *const types.LinkAttrs) void {
    if (attrs.vlan_id > 0) w.u16v(nl.IFLA_VLAN_ID, attrs.vlan_id);
    // IFLA_VLAN_PROTOCOL is sent in network byte order.
    if (attrs.vlan_proto > 0) w.be16(nl.IFLA_VLAN_PROTOCOL, attrs.vlan_proto);
    if (attrs.vlan_flags_mask != 0) {
        const payload = nl.VlanFlagsPayload{
            .flags = attrs.vlan_flags,
            .mask = attrs.vlan_flags_mask,
        };
        w.put(nl.IFLA_VLAN_FLAGS, std.mem.asBytes(&payload));
    }
    putVlanQos(w, nl.IFLA_VLAN_INGRESS_QOS, attrs.getVlanIngressQos());
    putVlanQos(w, nl.IFLA_VLAN_EGRESS_QOS, attrs.getVlanEgressQos());
}

fn putVlanQos(w: Writer, attr_type: u16, map: []const types.VlanQosMapping) void {
    if (map.len == 0) return;
    const nest = w.begin(attr_type | nl.NLA_F_NESTED);
    for (map) |entry| w.put(IFLA_VLAN_QOS_MAPPING, std.mem.asBytes(&entry));
    w.end(nest);
}

// VETH_INFO_PEER: an ifinfomsg followed by the peer's attributes. Queue
// length, queue counts and MTU default to those of the primary device.
fn putVethData(w: Writer, attrs: *const types.LinkAttrs) void {
    const peer: types.PeerAttrs = attrs.peer orelse .{};

    const nest = w.begin(VETH_INFO_PEER);
    // The peer's flags stay clear: the kernel refuses to bring up a peer
    // that is not paired yet. linkAdd brings it up afterwards.
    const msg = nl.IfInfoMsg{ .family = nl.FAMILY_ALL };
    w.raw(std.mem.asBytes(&msg));

    if (peer.name_len > 0) w.putString(nl.IFLA_IFNAME, peer.getName());

    const tx_qlen = if (peer.tx_qlen >= 0) peer.tx_qlen else attrs.tx_qlen;
    if (tx_qlen >= 0) w.u32v(nl.IFLA_TXQLEN, @bitCast(tx_qlen));
    const num_tx = if (peer.num_tx_queues > 0) peer.num_tx_queues else attrs.num_tx_queues;
    if (num_tx > 0) w.u32v(nl.IFLA_NUM_TX_QUEUES, num_tx);
    const num_rx = if (peer.num_rx_queues > 0) peer.num_rx_queues else attrs.num_rx_queues;
    if (num_rx > 0) w.u32v(nl.IFLA_NUM_RX_QUEUES, num_rx);
    const mtu = if (peer.mtu > 0) peer.mtu else attrs.mtu;
    if (mtu > 0) w.u32v(nl.IFLA_MTU, mtu);

    if (peer.gso_max_segs > 0) w.u32v(nl.IFLA_GSO_MAX_SEGS, peer.gso_max_segs);
    if (peer.gso_max_size > 0) w.u32v(nl.IFLA_GSO_MAX_SIZE, peer.gso_max_size);
    if (peer.hardware_addr) |hw| w.put(nl.IFLA_ADDRESS, &hw);
    putNamespace(w, peer.namespace);
    w.end(nest);
}

const bridge_fields = [_]Field{
    rw("bridge_forward_delay", IFLA_BR_FORWARD_DELAY, .u32),
    rw("bridge_hello_time", IFLA_BR_HELLO_TIME, .u32),
    rw("bridge_max_age", IFLA_BR_MAX_AGE, .u32),
    rw("bridge_ageing_time", IFLA_BR_AGEING_TIME, .u32),
    rw("bridge_stp_state", IFLA_BR_STP_STATE, .u32),
    rw("bridge_priority", IFLA_BR_PRIORITY, .u16),
    rw("bridge_vlan_filtering", IFLA_BR_VLAN_FILTERING, .u8),
    rw("bridge_vlan_protocol", IFLA_BR_VLAN_PROTOCOL, .be16),
    rw("bridge_group_fwd_mask", IFLA_BR_GROUP_FWD_MASK, .u16),
    rw("bridge_vlan_default_pvid", IFLA_BR_VLAN_DEFAULT_PVID, .u16),
    rw("bridge_vlan_stats_enabled", IFLA_BR_VLAN_STATS_ENABLED, .u8),
    rw("bridge_mcast_router", IFLA_BR_MCAST_ROUTER, .u8),
    rw("bridge_mcast_snooping", IFLA_BR_MCAST_SNOOPING, .u8),
    rw("bridge_mcast_query_use_ifaddr", IFLA_BR_MCAST_QUERY_USE_IFADDR, .u8),
    rw("bridge_mcast_querier", IFLA_BR_MCAST_QUERIER, .u8),
    rw("bridge_mcast_hash_max", IFLA_BR_MCAST_HASH_MAX, .u32),
    rw("bridge_mcast_last_member_cnt", IFLA_BR_MCAST_LAST_MEMBER_CNT, .u32),
    rw("bridge_mcast_startup_query_cnt", IFLA_BR_MCAST_STARTUP_QUERY_CNT, .u32),
    rw("bridge_mcast_last_member_intvl", IFLA_BR_MCAST_LAST_MEMBER_INTVL, .u64),
    rw("bridge_mcast_membership_intvl", IFLA_BR_MCAST_MEMBERSHIP_INTVL, .u64),
    rw("bridge_mcast_querier_intvl", IFLA_BR_MCAST_QUERIER_INTVL, .u64),
    rw("bridge_mcast_query_intvl", IFLA_BR_MCAST_QUERY_INTVL, .u64),
    rw("bridge_mcast_query_response_intvl", IFLA_BR_MCAST_QUERY_RESPONSE_INTVL, .u64),
    rw("bridge_mcast_startup_query_intvl", IFLA_BR_MCAST_STARTUP_QUERY_INTVL, .u64),
    rw("bridge_mcast_stats_enabled", IFLA_BR_MCAST_STATS_ENABLED, .u8),
    rw("bridge_mcast_igmp_version", IFLA_BR_MCAST_IGMP_VERSION, .u8),
    rw("bridge_mcast_mld_version", IFLA_BR_MCAST_MLD_VERSION, .u8),
    rw("bridge_nf_call_iptables", IFLA_BR_NF_CALL_IPTABLES, .u8),
    rw("bridge_nf_call_ip6tables", IFLA_BR_NF_CALL_IP6TABLES, .u8),
    rw("bridge_nf_call_arptables", IFLA_BR_NF_CALL_ARPTABLES, .u8),
};

const bond_fields = [_]Field{
    rw("bond_mode", IFLA_BOND_MODE, .u8),
    rw("bond_active_slave", IFLA_BOND_ACTIVE_SLAVE, .u32),
    rw("bond_miimon", IFLA_BOND_MIIMON, .u32),
    rw("bond_up_delay", IFLA_BOND_UPDELAY, .u32),
    rw("bond_down_delay", IFLA_BOND_DOWNDELAY, .u32),
    rw("bond_use_carrier", IFLA_BOND_USE_CARRIER, .u8),
    rw("bond_arp_interval", IFLA_BOND_ARP_INTERVAL, .u32),
    rw("bond_arp_validate", IFLA_BOND_ARP_VALIDATE, .u32),
    rw("bond_arp_all_targets", IFLA_BOND_ARP_ALL_TARGETS, .u32),
    rw("bond_primary", IFLA_BOND_PRIMARY, .u32),
    rw("bond_primary_reselect", IFLA_BOND_PRIMARY_RESELECT, .u8),
    rw("bond_fail_over_mac", IFLA_BOND_FAIL_OVER_MAC, .u8),
    rw("bond_xmit_hash_policy", IFLA_BOND_XMIT_HASH_POLICY, .u8),
    rw("bond_resend_igmp", IFLA_BOND_RESEND_IGMP, .u32),
    rw("bond_num_peer_notif", IFLA_BOND_NUM_PEER_NOTIF, .u8),
    rw("bond_all_slaves_active", IFLA_BOND_ALL_SLAVES_ACTIVE, .u8),
    rw("bond_min_links", IFLA_BOND_MIN_LINKS, .u32),
    rw("bond_lp_interval", IFLA_BOND_LP_INTERVAL, .u32),
    rw("bond_packets_per_slave", IFLA_BOND_PACKETS_PER_SLAVE, .u32),
    rw("bond_lacp_rate", IFLA_BOND_AD_LACP_RATE, .u8),
    rw("bond_ad_select", IFLA_BOND_AD_SELECT, .u8),
    rw("bond_ad_actor_sys_prio", IFLA_BOND_AD_ACTOR_SYS_PRIO, .u16),
    rw("bond_ad_user_port_key", IFLA_BOND_AD_USER_PORT_KEY, .u16),
    rw("bond_ad_actor_system", IFLA_BOND_AD_ACTOR_SYSTEM, .mac),
    rw("bond_tlb_dynamic_lb", IFLA_BOND_TLB_DYNAMIC_LB, .u8),
    rw("bond_peer_notif_delay", IFLA_BOND_PEER_NOTIF_DELAY, .u32),
    rw("bond_ad_lacp_active", IFLA_BOND_AD_LACP_ACTIVE, .u8),
    rw("bond_missed_max", IFLA_BOND_MISSED_MAX, .u8),
};

const bond_ad_info_fields = [_]Field{
    ro("aggregator_id", IFLA_BOND_AD_INFO_AGGREGATOR, .u16),
    ro("num_ports", IFLA_BOND_AD_INFO_NUM_PORTS, .u16),
    ro("actor_key", IFLA_BOND_AD_INFO_ACTOR_KEY, .u16),
    ro("partner_key", IFLA_BOND_AD_INFO_PARTNER_KEY, .u16),
    ro("partner_mac", IFLA_BOND_AD_INFO_PARTNER_MAC, .mac),
};

const bond_slave_fields = [_]Field{
    ro("state", IFLA_BOND_SLAVE_STATE, .u8),
    ro("mii_status", IFLA_BOND_SLAVE_MII_STATUS, .u8),
    ro("link_failure_count", IFLA_BOND_SLAVE_LINK_FAILURE_COUNT, .u32),
    ro("perm_hardware_addr", IFLA_BOND_SLAVE_PERM_HWADDR, .mac),
    ro("queue_id", IFLA_BOND_SLAVE_QUEUE_ID, .u16),
    ro("aggregator_id", IFLA_BOND_SLAVE_AD_AGGREGATOR_ID, .u16),
    ro("ad_actor_oper_port_state", IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE, .u8),
    ro("ad_partner_oper_port_state", IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE, .u16),
};

fn putBondData(w: Writer, attrs: *const types.LinkAttrs) void {
    putFields(w, attrs, &bond_fields);
    const targets = attrs.getBondArpIpTargets();
    if (targets.len > 0) {
        // Each target is an attribute typed with its position in the list.
        const nest = w.begin(IFLA_BOND_ARP_IP_TARGET | nl.NLA_F_NESTED);
        for (targets, 0..) |target, i| w.put(@intCast(i), &target);
        w.end(nest);
    }
}

const macvlan_fields = [_]Field{
    rw("macvlan_flags", IFLA_MACVLAN_FLAGS, .u16),
    rw("macvlan_bc_queue_len", IFLA_MACVLAN_BC_QUEUE_LEN, .u32),
    ro("macvlan_bc_queue_len_used", IFLA_MACVLAN_BC_QUEUE_LEN_USED, .u32),
    ro("macvlan_mac_addr_count", IFLA_MACVLAN_MACADDR_COUNT, .u32),
};

fn putMacvlanData(w: Writer, attrs: *const types.LinkAttrs) void {
    if (attrs.macvlan_mode != .default) w.u32v(IFLA_MACVLAN_MODE, @backingInt(attrs.macvlan_mode));
    putFields(w, attrs, &macvlan_fields);
    putMacvlanMacAddrs(w, MACVLAN_MACADDR_SET, attrs.getMacvlanMacAddrs());
}

// The source address list of a macvlan in source mode: what to do with the
// list, then the addresses.
fn putMacvlanMacAddrs(w: Writer, mode: u32, addrs: []const [6]u8) void {
    if (addrs.len == 0 and mode == MACVLAN_MACADDR_SET) return;
    w.u32v(IFLA_MACVLAN_MACADDR_MODE, mode);
    if (addrs.len == 0) return;
    const nest = w.begin(IFLA_MACVLAN_MACADDR_DATA | nl.NLA_F_NESTED);
    for (addrs) |mac| w.put(IFLA_MACVLAN_MACADDR, &mac);
    w.end(nest);
}

const ipvlan_fields = [_]Field{
    rw("ipvlan_mode", IFLA_IPVLAN_MODE, .u16),
    rw("ipvlan_flag", IFLA_IPVLAN_FLAGS, .u16),
};

const vxlan_fields = [_]Field{
    rw("vxlan_vni_filter", nl.IFLA_VXLAN_VNIFILTER, .u8),
    rw("vxlan_link", nl.IFLA_VXLAN_LINK, .u32),
    rw("vxlan_ttl", nl.IFLA_VXLAN_TTL, .u8),
    rw("vxlan_tos", nl.IFLA_VXLAN_TOS, .u8),
    rw("vxlan_learning", nl.IFLA_VXLAN_LEARNING, .u8),
    rw("vxlan_proxy", nl.IFLA_VXLAN_PROXY, .u8),
    rw("vxlan_rsc", nl.IFLA_VXLAN_RSC, .u8),
    rw("vxlan_l2miss", nl.IFLA_VXLAN_L2MISS, .u8),
    rw("vxlan_l3miss", nl.IFLA_VXLAN_L3MISS, .u8),
    rw("vxlan_udp_csum", nl.IFLA_VXLAN_UDP_CSUM, .u8),
    rw("vxlan_udp6_zero_csum_tx", nl.IFLA_VXLAN_UDP_ZERO_CSUM6_TX, .u8),
    rw("vxlan_udp6_zero_csum_rx", nl.IFLA_VXLAN_UDP_ZERO_CSUM6_RX, .u8),
    rw("vxlan_gbp", nl.IFLA_VXLAN_GBP, .flag),
    rw("vxlan_flow_based", IFLA_VXLAN_COLLECT_METADATA, .u8),
    rw("vxlan_ageing", nl.IFLA_VXLAN_AGEING, .u32),
    rw("vxlan_limit", nl.IFLA_VXLAN_LIMIT, .u32),
    rw("vxlan_port", nl.IFLA_VXLAN_PORT, .be16),
};

// A UDP source port range: two ports in network byte order.
fn putPortRange(w: Writer, attr_type: u16, low: u16, high: u16) void {
    if (low == 0 and high == 0) return;
    var range: [4]u8 = undefined;
    std.mem.writeInt(u16, range[0..2], low, .big);
    std.mem.writeInt(u16, range[2..4], high, .big);
    w.put(attr_type, &range);
}

fn putVxlanData(w: Writer, attrs: *const types.LinkAttrs) void {
    // In collect-metadata mode the VNI comes with each packet.
    if (attrs.vxlan_id > 0 and !attrs.vxlan_flow_based) w.u32v(nl.IFLA_VXLAN_ID, attrs.vxlan_id);
    w.ip(nl.IFLA_VXLAN_LOCAL, nl.IFLA_VXLAN_LOCAL6, attrs.vxlan_local);
    w.ip(nl.IFLA_VXLAN_GROUP, nl.IFLA_VXLAN_GROUP6, attrs.vxlan_group);
    putFields(w, attrs, &vxlan_fields);
    putPortRange(w, nl.IFLA_VXLAN_PORT_RANGE, attrs.vxlan_port_low, attrs.vxlan_port_high);
}

const geneve_fields = [_]Field{
    rw("geneve_inner_proto_inherit", IFLA_GENEVE_INNER_PROTO_INHERIT, .flag),
    rw("geneve_flow_based", IFLA_GENEVE_COLLECT_METADATA, .flag),
    rw("geneve_port", IFLA_GENEVE_PORT, .be16),
    rw("geneve_ttl", IFLA_GENEVE_TTL, .u8),
    rw("geneve_tos", IFLA_GENEVE_TOS, .u8),
    rw("geneve_udp_csum", IFLA_GENEVE_UDP_CSUM, .u8),
    rw("geneve_udp6_zero_csum_tx", IFLA_GENEVE_UDP_ZERO_CSUM6_TX, .u8),
    rw("geneve_udp6_zero_csum_rx", IFLA_GENEVE_UDP_ZERO_CSUM6_RX, .u8),
    rw("geneve_df", IFLA_GENEVE_DF, .u8),
};

fn putGeneveData(w: Writer, attrs: *const types.LinkAttrs) void {
    // In collect-metadata mode the VNI comes with each packet.
    if (attrs.geneve_id != 0 and !attrs.geneve_flow_based) w.u32v(IFLA_GENEVE_ID, attrs.geneve_id);
    w.ip(IFLA_GENEVE_REMOTE, IFLA_GENEVE_REMOTE6, attrs.geneve_remote);
    putFields(w, attrs, &geneve_fields);
    putPortRange(w, IFLA_GENEVE_PORT_RANGE, attrs.geneve_port_low, attrs.geneve_port_high);
}

// Fields of ipip, sit and ip6tnl tunnels that need no special handling.
const iptun_fields = [_]Field{
    rw("iptun_link", IFLA_IPTUN_LINK, .u32),
    rw("iptun_ttl", IFLA_IPTUN_TTL, .u8),
    rw("iptun_tos", IFLA_IPTUN_TOS, .u8),
    rw("iptun_proto", IFLA_IPTUN_PROTO, .u8),
    rw("iptun_encap_type", IFLA_IPTUN_ENCAP_TYPE, .u16),
    rw("iptun_encap_flags", IFLA_IPTUN_ENCAP_FLAGS, .u16),
    rw("iptun_encap_sport", IFLA_IPTUN_ENCAP_SPORT, .be16),
    rw("iptun_encap_dport", IFLA_IPTUN_ENCAP_DPORT, .be16),
};

// Only ipip and sit know path MTU discovery as an attribute.
const iptun_v4_fields = [_]Field{
    rw("iptun_pmtudisc", IFLA_IPTUN_PMTUDISC, .u8),
};

const iptun_v6_fields = [_]Field{
    rw("iptun_flags", IFLA_IPTUN_FLAGS, .u32),
    rw("iptun_flowinfo", IFLA_IPTUN_FLOWINFO, .be32),
    rw("iptun_encap_limit", IFLA_IPTUN_ENCAP_LIMIT, .u8),
};

fn putIptunData(w: Writer, attrs: *const types.LinkAttrs) LinkAddError!void {
    // ip6tnl runs over IPv6, ipip and sit over IPv4.
    const v6 = attrs.link_type == .ip6tnl;
    if (attrs.iptun_local) |a| if ((a == .v6) != v6) return error.InvalidArgument;
    if (attrs.iptun_remote) |a| if ((a == .v6) != v6) return error.InvalidArgument;

    if (attrs.iptun_flow_based) {
        // sit has no collect-metadata mode.
        if (attrs.link_type == .sit) return error.InvalidArgument;
        // In flow based mode, no other attributes need to be configured.
        return w.flag(IFLA_IPTUN_COLLECT_METADATA);
    }

    w.ip(IFLA_IPTUN_LOCAL, IFLA_IPTUN_LOCAL, attrs.iptun_local);
    w.ip(IFLA_IPTUN_REMOTE, IFLA_IPTUN_REMOTE, attrs.iptun_remote);
    putFields(w, attrs, &iptun_fields);
    if (v6) putFields(w, attrs, &iptun_v6_fields) else putFields(w, attrs, &iptun_v4_fields);
}

const vti_fields = [_]Field{
    rw("vti_link", IFLA_VTI_LINK, .u32),
    rw("vti_ikey", IFLA_VTI_IKEY, .be32),
    rw("vti_okey", IFLA_VTI_OKEY, .be32),
};

fn putVtiData(w: Writer, attrs: *const types.LinkAttrs) void {
    w.ip(IFLA_VTI_LOCAL, IFLA_VTI_LOCAL, attrs.vti_local);
    w.ip(IFLA_VTI_REMOTE, IFLA_VTI_REMOTE, attrs.vti_remote);
    putFields(w, attrs, &vti_fields);
}

// Size of the PDP context hash table of a GTP device created without one.
const gtp_default_pdp_hashsize = 131072;

fn putGtpData(w: Writer, attrs: *const types.LinkAttrs, purpose: Purpose) void {
    if (attrs.gtp_fd0) |fd| w.u32v(IFLA_GTP_FD0, @bitCast(fd));
    if (attrs.gtp_fd1) |fd| w.u32v(IFLA_GTP_FD1, @bitCast(fd));
    if (attrs.gtp_pdp_hashsize != 0) {
        w.u32v(IFLA_GTP_PDP_HASHSIZE, attrs.gtp_pdp_hashsize);
    } else if (purpose == .create) {
        w.u32v(IFLA_GTP_PDP_HASHSIZE, gtp_default_pdp_hashsize);
    }
    if (attrs.gtp_role != GTP_ROLE_GGSN) w.u32v(IFLA_GTP_ROLE, attrs.gtp_role);
}

const gtp_fields = [_]Field{
    ro("gtp_pdp_hashsize", IFLA_GTP_PDP_HASHSIZE, .u32),
    ro("gtp_role", IFLA_GTP_ROLE, .u32),
};

const xfrm_fields = [_]Field{
    ro("xfrm_if_id", IFLA_XFRM_IF_ID, .u32),
};

const ipoib_fields = [_]Field{
    ro("ipoib_pkey", IFLA_IPOIB_PKEY, .u16),
    ro("ipoib_mode", IFLA_IPOIB_MODE, .u16),
    ro("ipoib_umcast", IFLA_IPOIB_UMCAST, .u16),
};

// Port and ethertype are always sent; these are the optional ones.
const bareudp_fields = [_]Field{
    rw("bareudp_srcport_min", IFLA_BAREUDP_SRCPORT_MIN, .u16),
    rw("bareudp_multiproto", IFLA_BAREUDP_MULTIPROTO_MODE, .flag),
};

const bareudp_ro_fields = [_]Field{
    ro("bareudp_port", IFLA_BAREUDP_PORT, .be16),
    ro("bareudp_ethertype", IFLA_BAREUDP_ETHERTYPE, .be16),
};

const hsr_fields = [_]Field{
    rw("hsr_slave1", IFLA_HSR_SLAVE1, .u32),
    rw("hsr_slave2", IFLA_HSR_SLAVE2, .u32),
    rw("hsr_interlink", IFLA_HSR_INTERLINK, .u32),
    rw("hsr_multicast_spec", IFLA_HSR_MULTICAST_SPEC, .u8),
    rw("hsr_version", IFLA_HSR_VERSION, .u8),
    rw("hsr_protocol", IFLA_HSR_PROTOCOL, .u8),
    ro("hsr_supervision_addr", IFLA_HSR_SUPERVISION_ADDR, .mac),
    ro("hsr_seq_nr", IFLA_HSR_SEQ_NR, .u16),
};

const erspan_fields = [_]Field{
    rw("gre_erspan_ver", IFLA_GRE_ERSPAN_VER, .u8),
    rw("gre_erspan_index", IFLA_GRE_ERSPAN_INDEX, .u32),
    rw("gre_erspan_dir", IFLA_GRE_ERSPAN_DIR, .u8),
    rw("gre_erspan_hwid", IFLA_GRE_ERSPAN_HWID, .u16),
};

// Append the ERSPAN attributes to GRE attributes already in `buf`.
fn buildErspanData(buf: []u8, start: u32, attrs: *const types.LinkAttrs) u32 {
    var off = start;
    if (attrs.gre_flow_based) return off;
    if (attrs.gre_erspan_ver) |v| off = appendAttr(buf, off, IFLA_GRE_ERSPAN_VER, &nl.uint8Attr(v));
    if (attrs.gre_erspan_index) |v| off = appendAttr(buf, off, IFLA_GRE_ERSPAN_INDEX, &nl.uint32Attr(v));
    if (attrs.gre_erspan_dir) |v| off = appendAttr(buf, off, IFLA_GRE_ERSPAN_DIR, &nl.uint8Attr(v));
    if (attrs.gre_erspan_hwid) |v| off = appendAttr(buf, off, IFLA_GRE_ERSPAN_HWID, &nl.uint16Attr(v));
    return off;
}

fn appendAttr(buf: []u8, off: u32, attr_type: u16, data: []const u8) u32 {
    var a = nl.RtAttr.init(std.heap.page_allocator, attr_type, data);
    defer a.deinit();
    return off + nl.rtaAlign(a.serialize(buf[off..]));
}

fn buildGreData(buf: []u8, attrs: *const types.LinkAttrs) u32 {
    var off: u32 = 0;

    if (attrs.gre_flow_based) {
        // In flow based mode, no other attributes need to be configured.
        return appendAttr(buf, off, nl.IFLA_GRE_COLLECT_METADATA, &.{});
    }

    if (attrs.gre_local) |ip| off = appendAttr(buf, off, nl.IFLA_GRE_LOCAL, ip.toBytes());
    if (attrs.gre_remote) |ip| off = appendAttr(buf, off, nl.IFLA_GRE_REMOTE, ip.toBytes());

    // A non-zero key implies the GRE_KEY header flag in that direction.
    var iflags = attrs.gre_iflags;
    var oflags = attrs.gre_oflags;
    if (attrs.gre_ikey != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_IKEY, &nl.uint32AttrBE(attrs.gre_ikey));
        iflags |= nl.GRE_KEY;
    }
    if (attrs.gre_okey != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_OKEY, &nl.uint32AttrBE(attrs.gre_okey));
        oflags |= nl.GRE_KEY;
    }
    off = appendAttr(buf, off, nl.IFLA_GRE_IFLAGS, &nl.uint16AttrBE(iflags));
    off = appendAttr(buf, off, nl.IFLA_GRE_OFLAGS, &nl.uint16AttrBE(oflags));

    if (attrs.gre_link != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_LINK, &nl.uint32Attr(attrs.gre_link));
    }

    off = appendAttr(buf, off, nl.IFLA_GRE_PMTUDISC, &nl.uint8Attr(attrs.gre_pmtudisc));
    off = appendAttr(buf, off, nl.IFLA_GRE_TTL, &nl.uint8Attr(attrs.gre_ttl));
    off = appendAttr(buf, off, nl.IFLA_GRE_TOS, &nl.uint8Attr(attrs.gre_tos));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_TYPE, &nl.uint16Attr(attrs.gre_encap_type));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_FLAGS, &nl.uint16Attr(attrs.gre_encap_flags));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_SPORT, &nl.uint16AttrBE(attrs.gre_encap_sport));
    off = appendAttr(buf, off, nl.IFLA_GRE_ENCAP_DPORT, &nl.uint16AttrBE(attrs.gre_encap_dport));
    if (attrs.gre_ignore_df) |ignore| {
        off = appendAttr(buf, off, nl.IFLA_GRE_IGNORE_DF, &nl.uint8Attr(@intFromBool(ignore)));
    }
    if (attrs.gre_flowinfo != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_FLOWINFO, &nl.uint32AttrBE(attrs.gre_flowinfo));
    }
    if (attrs.gre_tnl_flags != 0) {
        off = appendAttr(buf, off, nl.IFLA_GRE_FLAGS, &nl.uint32Attr(attrs.gre_tnl_flags));
    }
    return off;
}

fn buildNetkitData(buf: []u8, attrs: *const types.LinkAttrs, purpose: Purpose) LinkAddError!u32 {
    var off: u32 = 0;
    off = appendAttr(buf, off, nl.IFLA_NETKIT_POLICY, &nl.uint32Attr(@backingInt(attrs.netkit_policy)));
    off = appendAttr(buf, off, nl.IFLA_NETKIT_PEER_POLICY, &nl.uint32Attr(@backingInt(attrs.netkit_peer_policy)));
    // The kernel refuses a change that carries any of the rest.
    if (purpose == .modify and attrs.peer == null) return off;

    const peer: types.PeerAttrs = attrs.peer orelse .{};
    if (attrs.netkit_mode != .l2 and (attrs.hardware_addr != null or peer.hardware_addr != null)) {
        // netkit only allows setting an Ethernet address in L2 mode.
        return error.InvalidArgument;
    }

    off = appendAttr(buf, off, nl.IFLA_NETKIT_MODE, &nl.uint32Attr(@backingInt(attrs.netkit_mode)));
    off = appendAttr(buf, off, nl.IFLA_NETKIT_SCRUB, &nl.uint32Attr(@backingInt(attrs.netkit_scrub)));
    off = appendAttr(buf, off, nl.IFLA_NETKIT_PEER_SCRUB, &nl.uint32Attr(@backingInt(attrs.netkit_peer_scrub)));

    // Headroom and tailroom set on the primary device are carried over to the
    // peer by the kernel.
    if (attrs.netkit_headroom > 0) {
        off = appendAttr(buf, off, nl.IFLA_NETKIT_HEADROOM, &nl.uint16Attr(attrs.netkit_headroom));
    }
    if (attrs.netkit_tailroom > 0) {
        off = appendAttr(buf, off, nl.IFLA_NETKIT_TAILROOM, &nl.uint16Attr(attrs.netkit_tailroom));
    }

    // IFLA_NETKIT_PEER_INFO: an ifinfomsg followed by the peer's attributes.
    var peer_buf: [160]u8 = undefined;
    var peer_off: u32 = @sizeOf(nl.IfInfoMsg);
    var peer_msg = nl.IfInfoMsg{ .family = nl.FAMILY_ALL };
    if (peer.up) {
        peer_msg.flags = nl.IFF_UP;
        peer_msg.change = nl.IFF_UP;
    }
    @memcpy(peer_buf[0..@sizeOf(nl.IfInfoMsg)], std.mem.asBytes(&peer_msg));

    if (peer.name_len > 0) {
        // The name buffer always holds a terminating zero after the name.
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_IFNAME, peer.name[0 .. peer.name_len + 1]);
    }
    if (peer.num_rx_queues > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_NUM_RX_QUEUES, &nl.uint32Attr(peer.num_rx_queues));
    }
    if (peer.num_tx_queues > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_NUM_TX_QUEUES, &nl.uint32Attr(peer.num_tx_queues));
    }
    if (peer.mtu > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_MTU, &nl.uint32Attr(peer.mtu));
    }
    if (peer.gso_max_segs > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_GSO_MAX_SEGS, &nl.uint32Attr(peer.gso_max_segs));
    }
    if (peer.gso_max_size > 0) {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_GSO_MAX_SIZE, &nl.uint32Attr(peer.gso_max_size));
    }
    if (peer.hardware_addr) |hw| {
        peer_off = appendAttr(&peer_buf, peer_off, nl.IFLA_ADDRESS, &hw);
    }
    off = appendAttr(buf, off, nl.IFLA_NETKIT_PEER_INFO, peer_buf[0..peer_off]);
    return off;
}

const TunIfReq = extern struct {
    name: [nl.IFNAMSIZ]u8 = @splat(0),
    flags: u16 = 0,
    pad: [22]u8 = @splat(0),
};

const TUNSETIFF = linux.IOCTL.IOW('T', 202, c_int);
const TUNSETPERSIST = linux.IOCTL.IOW('T', 203, c_int);
const TUNSETOWNER = linux.IOCTL.IOW('T', 204, c_int);
const TUNSETGROUP = linux.IOCTL.IOW('T', 206, c_int);

// The TUNSETIFF flags for a TUN/TAP device: the caller's flags, or the
// single-queue / multi-queue defaults when none are given, plus the mode bit.
pub fn tuntapIfFlags(attrs: *const types.LinkAttrs) u16 {
    var flags = attrs.tuntap_flags;
    if (flags == 0) {
        flags = if (attrs.tuntap_queues == 0) nl.TUNTAP_DEFAULTS else nl.TUNTAP_MULTI_QUEUE_DEFAULTS;
    }
    return flags | @backingInt(attrs.tuntap_mode);
}

// linkAddTuntap creates a TUN/TAP device through /dev/net/tun.
// Equivalent to: `ip tuntap add $name mode $mode`
//
// One queue is opened per `tuntap_queues` (at least one). With `fds_out`, the
// queue file descriptors are stored there and belong to the caller; it must
// hold at least that many entries. Without it they are closed again, which
// only leaves a device behind if it is persistent.
//
// On success `attrs` holds the name the kernel gave the device, which differs
// from the requested one for an empty name or a template such as "tap%d".
pub fn linkAddTuntap(attrs: *types.LinkAttrs, fds_out: ?[]linux.fd_t) LinkAddError!void {
    if (attrs.name_truncated or attrs.name_len >= nl.IFNAMSIZ) return error.NameTooLong;
    const name = attrs.getName();

    const queues: usize = @max(attrs.tuntap_queues, 1);
    if (fds_out) |out| {
        if (out.len < queues) return error.InvalidArgument;
    } else if (attrs.tuntap_non_persist) {
        // The device would disappear as soon as the descriptors are closed.
        return error.InvalidArgument;
    }

    var req: TunIfReq = .{ .flags = tuntapIfFlags(attrs) };
    @memcpy(req.name[0..name.len], name);

    var local_fds: [8]linux.fd_t = undefined;
    const fds: []linux.fd_t = if (fds_out) |out| out[0..queues] else blk: {
        if (queues > local_fds.len) return error.InvalidArgument;
        break :blk local_fds[0..queues];
    };

    var opened: usize = 0;
    errdefer for (fds[0..opened]) |fd| {
        _ = linux.close(fd);
    };

    for (fds, 0..) |*slot, i| {
        const open_rc = linux.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(open_rc) != .SUCCESS) return error.TunOpenFailed;
        const fd: linux.fd_t = @intCast(open_rc);
        slot.* = fd;
        opened += 1;

        var iter_req = req;
        if (linux.errno(linux.ioctl(fd, TUNSETIFF, @intFromPtr(&iter_req))) != .SUCCESS) {
            return error.TunIoctlFailed;
        }
        if (attrs.tuntap_owner) |owner| {
            if (linux.errno(linux.ioctl(fd, TUNSETOWNER, owner)) != .SUCCESS) return error.TunIoctlFailed;
        }
        if (attrs.tuntap_group) |group| {
            if (linux.errno(linux.ioctl(fd, TUNSETGROUP, group)) != .SUCCESS) return error.TunIoctlFailed;
        }

        if (i == 0) {
            // Later queues must attach to the device the kernel actually
            // created, which is also the name reported back to the caller.
            req.name = iter_req.name;
            req.flags &= ~nl.IFF_TUN_EXCL;
        }
    }

    const persist: usize = @intFromBool(!attrs.tuntap_non_persist);
    if (linux.errno(linux.ioctl(fds[0], TUNSETPERSIST, persist)) != .SUCCESS) {
        return error.TunIoctlFailed;
    }

    const kernel_name = std.mem.sliceTo(&req.name, 0);
    attrs.setName(kernel_name);

    if (fds_out == null) {
        for (fds) |fd| _ = linux.close(fd);
    }
}

// linkDel removes a link device.
// Equivalent to: `ip link del $link`
pub fn linkDel(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_DELLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    return req.executeDiscard(sock);
}

// linkList retrieves all link devices.
// Equivalent to: `ip link show`
pub fn linkList(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator) ![]types.LinkAttrs {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, nl.NLM_F_DUMP);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
    };
    req.addData(std.mem.asBytes(&msg));

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }

    var links: std.ArrayList(types.LinkAttrs) = .empty;
    errdefer links.deinit(allocator);

    for (msgs) |data| {
        if (data.len < @sizeOf(nl.IfInfoMsg)) continue;
        const link_val = parseLinkMsg(data);
        try links.append(allocator, link_val);
    }

    return try links.toOwnedSlice(allocator);
}

// Fill `req` with an RTM_GETLINK request for one link, selected by a
// non-zero index or else by name. A name too long for an interface name is
// looked up as an alternative name; one too long even for that marks the
// request as overflowed, so it is refused when executed. A non-zero `ext_mask` (RTEXT_FILTER_*)
// asks for optional parts of the answer.
pub fn buildLinkGetRequest(req: *nl.NetlinkRequest, index: i32, name: []const u8, ext_mask: u32) void {
    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    const w = Writer{ .req = req };
    if (ext_mask != 0) w.u32v(nl.IFLA_EXT_MASK, ext_mask);
    if (index == 0 and name.len > 0) {
        var buf: [types.alt_name_size]u8 = @splat(0);
        if (name.len >= buf.len) {
            req.overflowed = true;
            return;
        }
        @memcpy(buf[0..name.len], name);
        const attr_type = if (name.len >= nl.IFNAMSIZ) nl.IFLA_ALT_IFNAME else nl.IFLA_IFNAME;
        w.put(attr_type, buf[0 .. name.len + 1]);
    }
}

const ENODEV = 19;

// Ask the kernel for a single link.
fn getLink(sock: *nl.NetlinkSocket, index: i32, name: []const u8) LinkError!types.LinkAttrs {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    buildLinkGetRequest(&req, index, name, 0);

    const msgs = req.executeAlloc(sock, std.heap.page_allocator) catch |err| {
        return if (err == error.NetlinkError and sock.last_errno == ENODEV) error.LinkNotFound else err;
    };
    defer {
        for (msgs) |item| std.heap.page_allocator.free(item);
        std.heap.page_allocator.free(msgs);
    }

    if (msgs.len == 0 or msgs[0].len < @sizeOf(nl.IfInfoMsg)) return error.LinkNotFound;
    return parseLinkMsg(msgs[0]);
}

// linkByName finds a link by its name or one of its alternative names.
// Equivalent to: `ip link show $name`
pub fn linkByName(sock: *nl.NetlinkSocket, name: []const u8) LinkError!types.LinkAttrs {
    if (name.len == 0 or name.len >= types.alt_name_size) return error.LinkNotFound;
    return getLink(sock, 0, name);
}

// linkByAlias finds the first link whose alias (`ip link set $link alias`)
// is `alias`. The kernel cannot look a link up by alias, so this walks the
// whole link list.
pub fn linkByAlias(sock: *nl.NetlinkSocket, alias: []const u8) LinkError!types.LinkAttrs {
    const links = try linkList(sock, std.heap.page_allocator);
    defer std.heap.page_allocator.free(links);

    for (links) |link| {
        if (link.alias_len > 0 and std.mem.eql(u8, link.getAlias(), alias)) return link;
    }
    return error.LinkNotFound;
}

// linkByIndex finds a link by index.
pub fn linkByIndex(sock: *nl.NetlinkSocket, index: i32) LinkError!types.LinkAttrs {
    if (index <= 0) return error.LinkNotFound;
    return getLink(sock, index, "");
}

// linkVfList retrieves the SR-IOV virtual functions of a link; the result is
// empty for a link without any. The caller frees the slice.
// Equivalent to: `ip link show $link` (the `vf` lines)
pub fn linkVfList(sock: *nl.NetlinkSocket, allocator: std.mem.Allocator, index: i32) ![]types.VfInfo {
    var req = nl.NetlinkRequest.init(nl.RTM_GETLINK, 0);
    buildLinkGetRequest(&req, index, "", RTEXT_FILTER_VF);

    const msgs = try req.executeAlloc(sock, allocator);
    defer {
        for (msgs) |item| allocator.free(item);
        allocator.free(msgs);
    }
    if (msgs.len == 0) return error.LinkNotFound;

    const vfs = try allocator.alloc(types.VfInfo, parseLinkVfs(msgs[0], &.{}));
    _ = parseLinkVfs(msgs[0], vfs);
    return vfs;
}

// Decode the virtual functions carried by an RTM_NEWLINK payload into `out`.
// Returns how many the message describes, which exceeds out.len when `out`
// is too small to hold them all.
pub fn parseLinkVfs(data: []const u8, out: []types.VfInfo) usize {
    if (data.len < @sizeOf(nl.IfInfoMsg)) return 0;
    var iter = nl.parseAttrs(data[@sizeOf(nl.IfInfoMsg)..]);
    while (iter.next()) |attr| {
        if (attr.type_ == nl.IFLA_VFINFO_LIST) return parseVfInfoList(attr.data, out);
    }
    return 0;
}

const VfMac = extern struct { vf: u32, mac: [32]u8 };
const VfVlan = extern struct { vf: u32, vlan: u32, qos: u32 };
const VfVlanInfo = extern struct { vf: u32, vlan: u32, qos: u32, vlan_proto: u16, pad: u16 };
const VfRate = extern struct { vf: u32, min_tx_rate: u32, max_tx_rate: u32 };
// Layout shared by the attributes that carry one value per function:
// tx rate, spoof checking, link state, RSS query and trust.
const VfSetting = extern struct { vf: u32, setting: u32 };

// Decode an IFLA_VFINFO_LIST payload into `out`. Returns the number of
// entries in the list; those beyond out.len are counted but not stored.
pub fn parseVfInfoList(data: []const u8, out: []types.VfInfo) usize {
    var count: usize = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ != IFLA_VF_INFO) continue;
        if (count < out.len) out[count] = parseVfInfo(attr.data, @intCast(count));
        count += 1;
    }
    return count;
}

fn vfSetting(data: []const u8, vf: *types.VfInfo) ?u32 {
    if (data.len < @sizeOf(VfSetting)) return null;
    const s = nl.bytesAsValue(VfSetting, data);
    vf.id = s.vf;
    return s.setting;
}

// One IFLA_VF_INFO entry. `position` numbers the function when no attribute
// names it.
fn parseVfInfo(data: []const u8, position: u32) types.VfInfo {
    var vf = types.VfInfo{ .id = position };
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_VF_MAC => {
                if (attr.data.len >= @sizeOf(VfMac)) {
                    const mac = nl.bytesAsValue(VfMac, attr.data);
                    vf.id = mac.vf;
                    vf.mac = mac.mac[0..6].*;
                }
            },
            IFLA_VF_VLAN => {
                if (attr.data.len >= @sizeOf(VfVlan)) {
                    const vlan = nl.bytesAsValue(VfVlan, attr.data);
                    vf.id = vlan.vf;
                    vf.vlan = vlan.vlan;
                    vf.qos = vlan.qos;
                }
            },
            IFLA_VF_VLAN_LIST => {
                // The first entry holds the protocol of the outer tag.
                var list = nl.parseAttrs(attr.data);
                while (list.next()) |entry| {
                    if (entry.type_ != IFLA_VF_VLAN_INFO or entry.data.len < 14) continue;
                    vf.vlan_proto = std.mem.readInt(u16, entry.data[12..14], .big);
                    break;
                }
            },
            IFLA_VF_TX_RATE => {
                if (vfSetting(attr.data, &vf)) |rate| vf.tx_rate = rate;
            },
            IFLA_VF_SPOOFCHK => {
                // The kernel reports -1 when the driver cannot tell.
                if (vfSetting(attr.data, &vf)) |v| vf.spoofchk = v != 0 and v != 0xffffffff;
            },
            IFLA_VF_LINK_STATE => {
                if (vfSetting(attr.data, &vf)) |v| vf.link_state = v;
            },
            IFLA_VF_RATE => {
                if (attr.data.len >= @sizeOf(VfRate)) {
                    const rate = nl.bytesAsValue(VfRate, attr.data);
                    vf.id = rate.vf;
                    vf.min_tx_rate = rate.min_tx_rate;
                    vf.max_tx_rate = rate.max_tx_rate;
                }
            },
            IFLA_VF_RSS_QUERY_EN => {
                if (vfSetting(attr.data, &vf)) |v| vf.rss_query = v != 0 and v != 0xffffffff;
            },
            IFLA_VF_TRUST => {
                if (vfSetting(attr.data, &vf)) |v| vf.trust = v != 0 and v != 0xffffffff;
            },
            IFLA_VF_STATS => parseFields(attr.data, &vf, &vf_stats_fields),
            else => {},
        }
    }
    return vf;
}

const vf_stats_fields = [_]Field{
    ro("rx_packets", IFLA_VF_STATS_RX_PACKETS, .u64),
    ro("tx_packets", IFLA_VF_STATS_TX_PACKETS, .u64),
    ro("rx_bytes", IFLA_VF_STATS_RX_BYTES, .u64),
    ro("tx_bytes", IFLA_VF_STATS_TX_BYTES, .u64),
    ro("broadcast", IFLA_VF_STATS_BROADCAST, .u64),
    ro("multicast", IFLA_VF_STATS_MULTICAST, .u64),
    ro("rx_dropped", IFLA_VF_STATS_RX_DROPPED, .u64),
    ro("tx_dropped", IFLA_VF_STATS_TX_DROPPED, .u64),
};

// Copy a string attribute, without its terminator, into a fixed buffer that
// keeps one byte for a terminator of its own. Returns the length stored.
fn copyString(dst: []u8, data: []const u8) u8 {
    const end = std.mem.indexOfScalar(u8, data, 0) orelse data.len;
    const len = @min(end, dst.len - 1, std.math.maxInt(u8));
    @memcpy(dst[0..len], data[0..len]);
    dst[len] = 0;
    return @intCast(len);
}

// Top-level attributes that are a plain number.
const link_fields = [_]Field{
    ro("mtu", nl.IFLA_MTU, .u32),
    ro("group", nl.IFLA_GROUP, .u32),
    ro("num_tx_queues", nl.IFLA_NUM_TX_QUEUES, .u32),
    ro("num_rx_queues", nl.IFLA_NUM_RX_QUEUES, .u32),
    ro("gso_max_segs", nl.IFLA_GSO_MAX_SEGS, .u32),
    ro("gso_max_size", nl.IFLA_GSO_MAX_SIZE, .u32),
    ro("gro_max_size", nl.IFLA_GRO_MAX_SIZE, .u32),
    ro("tso_max_segs", nl.IFLA_TSO_MAX_SEGS, .u32),
    ro("tso_max_size", nl.IFLA_TSO_MAX_SIZE, .u32),
    ro("gso_ipv4_max_size", nl.IFLA_GSO_IPV4_MAX_SIZE, .u32),
    ro("gro_ipv4_max_size", nl.IFLA_GRO_IPV4_MAX_SIZE, .u32),
    ro("promisc", nl.IFLA_PROMISCUITY, .u32),
    ro("allmulti", nl.IFLA_ALLMULTI, .u32),
    ro("num_vf", nl.IFLA_NUM_VF, .u32),
    ro("headroom", nl.IFLA_HEADROOM, .u16),
    ro("tailroom", nl.IFLA_TAILROOM, .u16),
};

// Decode an RTM_NEWLINK payload (ifinfomsg followed by attributes).
pub fn parseLinkMsg(data: []const u8) types.LinkAttrs {
    var attrs = types.LinkAttrs{};

    if (data.len < @sizeOf(nl.IfInfoMsg)) return attrs;

    const info = nl.bytesAsValue(nl.IfInfoMsg, data);
    attrs.index = info.index;
    attrs.raw_flags = info.flags;
    attrs.flags = info.flags;
    attrs.encap_type_len = @intCast(encapTypeName(info.type_, &attrs.encap_type).len);
    // Until the kernel sends a count, the flags tell whether the modes are on.
    attrs.allmulti = @intFromBool(info.flags & nl.IFF_ALLMULTI != 0);
    attrs.multi = @intFromBool(info.flags & nl.IFF_MULTICAST != 0);

    const attr_data = data[@sizeOf(nl.IfInfoMsg)..];
    parseFields(attr_data, &attrs, &link_fields);

    var stats32: ?[]const u8 = null;
    var iter = nl.parseAttrs(attr_data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_IFNAME => attrs.name_len = copyString(&attrs.name, attr.data),
            nl.IFLA_TXQLEN => {
                if (attr.data.len >= 4) attrs.tx_qlen = nl.readInt32(attr.data);
            },
            nl.IFLA_MASTER => {
                if (attr.data.len >= 4) attrs.master_index = nl.readInt32(attr.data);
            },
            nl.IFLA_LINK => {
                if (attr.data.len >= 4) attrs.parent_index = nl.readInt32(attr.data);
            },
            nl.IFLA_LINK_NETNSID => {
                if (attr.data.len >= 4) attrs.net_ns_id = nl.readInt32(attr.data);
            },
            nl.IFLA_OPERSTATE => {
                // States this library does not know stay "unknown".
                if (attr.data.len >= 1 and attr.data[0] <= @backingInt(types.LinkOperState.up)) {
                    attrs.oper_state = @fromBackingInt(attr.data[0]);
                }
            },
            nl.IFLA_ADDRESS => {
                if (attr.data.len == 6) {
                    attrs.hardware_addr = attr.data[0..6].*;
                }
            },
            nl.IFLA_PERM_ADDRESS => {
                // Devices without a permanent address report zeros.
                if (attr.data.len == 6 and !std.mem.allEqual(u8, attr.data, 0)) {
                    attrs.perm_hardware_addr = attr.data[0..6].*;
                }
            },
            nl.IFLA_LINKINFO => {
                parseLinkInfo(attr.data, &attrs);
            },
            nl.IFLA_STATS => stats32 = attr.data,
            nl.IFLA_STATS64 => {
                if (attr.data.len >= @sizeOf(types.LinkStatistics64)) {
                    attrs.statistics = nl.bytesAsValue(types.LinkStatistics64, attr.data);
                }
            },
            nl.IFLA_IFALIAS => attrs.alias_len = copyString(&attrs.alias, attr.data),
            nl.IFLA_XDP => {
                attrs.xdp = parseLinkXdp(attr.data);
            },
            IFLA_PROP_LIST => parseAltNames(attr.data, &attrs),
            nl.IFLA_PARENT_DEV_NAME => attrs.parent_dev_len = copyString(&attrs.parent_dev, attr.data),
            nl.IFLA_PARENT_DEV_BUS_NAME => attrs.parent_dev_bus_len = copyString(&attrs.parent_dev_bus, attr.data),
            nl.IFLA_PHYS_SWITCH_ID => {
                const len = @min(attr.data.len, attrs.phys_switch_id.len);
                @memcpy(attrs.phys_switch_id[0..len], attr.data[0..len]);
                attrs.phys_switch_id_len = @intCast(len);
            },
            else => {},
        }
    }

    // The 32-bit counters only matter when the kernel sent no 64-bit ones.
    if (attrs.statistics == null) {
        if (stats32) |raw| attrs.statistics = widenStats(raw);
    }

    return attrs;
}

// Number of counters in the kernel's rtnl_link_stats that have a
// counterpart of the same name and position in LinkStatistics64.
const stats_counters = @sizeOf(types.LinkStatistics64) / @sizeOf(u64);

// Widen an IFLA_STATS payload (32-bit counters) to LinkStatistics64.
fn widenStats(raw: []const u8) ?types.LinkStatistics64 {
    if (raw.len < stats_counters * @sizeOf(u32)) return null;
    var wide: [stats_counters]u64 = undefined;
    for (&wide, 0..) |*counter, i| counter.* = nl.readUint32(raw[i * 4 ..]);
    return nl.bytesAsValue(types.LinkStatistics64, std.mem.asBytes(&wide));
}

// IFLA_PROP_LIST: the alternative names of a link.
fn parseAltNames(data: []const u8, attrs: *types.LinkAttrs) void {
    attrs.alt_names_len = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ != nl.IFLA_ALT_IFNAME) continue;
        if (attrs.alt_names_len == types.max_alt_names) return;
        const i = attrs.alt_names_len;
        attrs.alt_name_lens[i] = copyString(&attrs.alt_names[i], attr.data);
        attrs.alt_names_len += 1;
    }
}

// The name of a hardware type (ARPHRD_*), as `ip link` would show it,
// written to `buf` when it has to be composed.
pub fn encapTypeName(arp_type: u16, buf: *[32]u8) []const u8 {
    const name: []const u8 = switch (arp_type) {
        0 => "generic",
        1 => "ether",
        2 => "eether",
        3 => "ax25",
        4 => "pronet",
        5 => "chaos",
        6 => "ieee802",
        7 => "arcnet",
        8 => "atalk",
        15 => "dlci",
        19 => "atm",
        23 => "metricom",
        24 => "ieee1394",
        32 => "infiniband",
        256 => "slip",
        257 => "cslip",
        258 => "slip6",
        259 => "cslip6",
        260 => "rsrvd",
        264 => "adapt",
        270 => "rose",
        271 => "x25",
        272 => "hwx25",
        280 => "can",
        512 => "ppp",
        513 => "hdlc",
        516 => "lapb",
        517 => "ddcmp",
        518 => "rawhdlc",
        768 => "ipip",
        769 => "tunnel6",
        770 => "frad",
        771 => "skip",
        772 => "loopback",
        773 => "ltalk",
        774 => "fddi",
        775 => "bif",
        776 => "sit",
        777 => "ip/ddp",
        778 => "gre",
        779 => "pimreg",
        780 => "hippi",
        781 => "ash",
        782 => "econet",
        783 => "irda",
        784 => "fcpp",
        785 => "fcal",
        786 => "fcpl",
        // Fibre Channel fabric types.
        787...799 => std.fmt.bufPrint(buf, "fcfb{d}", .{arp_type - 787}) catch unreachable,
        800 => "tr",
        801 => "ieee802.11",
        802 => "ieee802.11/prism",
        803 => "ieee802.11/radiotap",
        804 => "ieee802.15.4",
        823 => "gre6",
        824 => "netlink",
        65534 => "none",
        65535 => "void",
        else => std.fmt.bufPrint(buf, "unknown{d}", .{arp_type}) catch unreachable,
    };
    if (name.ptr != @as([*]const u8, buf)) @memcpy(buf[0..name.len], name);
    return buf[0..name.len];
}

fn parseLinkXdp(data: []const u8) types.LinkXdp {
    var xdp = types.LinkXdp{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_XDP_ATTACHED => {
                if (attr.data.len >= 1) {
                    xdp.attach_mode = attr.data[0];
                    xdp.attached = attr.data[0] != 0;
                }
            },
            nl.IFLA_XDP_FLAGS => {
                if (attr.data.len >= 4) xdp.flags = nl.readUint32(attr.data);
            },
            nl.IFLA_XDP_PROG_ID => {
                if (attr.data.len >= 4) xdp.prog_id = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
    return xdp;
}

fn parseLinkInfo(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    var info_data: ?[]const u8 = null;
    var slave_data: ?[]const u8 = null;
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_INFO_KIND => {
                attrs.kind_len = copyString(&attrs.kind, attr.data);
                const end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
                attrs.link_type = types.LinkType.fromString(attr.data[0..end]);
            },
            nl.IFLA_INFO_DATA => {
                info_data = attr.data;
            },
            nl.IFLA_INFO_SLAVE_KIND => attrs.slave_kind_len = copyString(&attrs.slave_kind, attr.data),
            nl.IFLA_INFO_SLAVE_DATA => slave_data = attr.data,
            else => {},
        }
    }

    if (info_data) |d| parseInfoData(d, attrs);
    if (slave_data) |d| parseSlaveData(d, attrs);
}

fn parseSlaveData(data: []const u8, attrs: *types.LinkAttrs) void {
    const kind = attrs.getSlaveKind();
    if (std.mem.eql(u8, kind, "bond")) {
        var slave = types.BondSlave{};
        parseFields(data, &slave, &bond_slave_fields);
        attrs.bond_slave = slave;
    } else if (std.mem.eql(u8, kind, "vrf")) {
        var iter = nl.parseAttrs(data);
        while (iter.next()) |attr| {
            if (attr.type_ == IFLA_VRF_PORT_TABLE and attr.data.len >= 4) {
                attrs.vrf_slave_table = nl.readUint32(attr.data);
            }
        }
    }
}

fn parseInfoData(data: []const u8, attrs: *types.LinkAttrs) void {
    switch (attrs.link_type) {
        .vlan => parseVlanData(data, attrs),
        .bridge => parseFields(data, attrs, &bridge_fields),
        .bond => parseBondData(data, attrs),
        .macvlan, .macvtap => parseMacvlanData(data, attrs),
        .ipvlan, .ipvtap => parseFields(data, attrs, &ipvlan_fields),
        .gretap, .gretun => parseGreData(data, attrs),
        .erspan => {
            parseGreData(data, attrs);
            parseFields(data, attrs, &erspan_fields);
        },
        .vxlan => parseVxlanData(data, attrs),
        .geneve => parseGeneveData(data, attrs),
        .iptun, .sit, .ip6tnl => parseIptunData(data, attrs),
        .vti => parseVtiData(data, attrs),
        .vrf => {
            var iter = nl.parseAttrs(data);
            while (iter.next()) |attr| {
                if (attr.type_ == IFLA_VRF_TABLE and attr.data.len >= 4) attrs.vrf_table = nl.readUint32(attr.data);
            }
        },
        .netkit => parseNetkitData(data, attrs),
        .tuntap => parseTuntapData(data, attrs),
        .gtp => parseGtpData(data, attrs),
        .xfrm => {
            parseFields(data, attrs, &xfrm_fields);
            var iter = nl.parseAttrs(data);
            while (iter.next()) |attr| {
                if (attr.type_ == IFLA_XFRM_LINK and attr.data.len >= 4) attrs.parent_index = nl.readInt32(attr.data);
            }
        },
        .ipoib => parseFields(data, attrs, &ipoib_fields),
        .bareudp => {
            parseFields(data, attrs, &bareudp_ro_fields);
            parseFields(data, attrs, &bareudp_fields);
        },
        .hsr => parseFields(data, attrs, &hsr_fields),
        .can => attrs.can = parseCanData(data),
        else => {},
    }
}

fn parseVlanData(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_VLAN_ID => {
                if (attr.data.len >= 2) attrs.vlan_id = nl.readUint16(attr.data);
            },
            nl.IFLA_VLAN_PROTOCOL => {
                // network byte order on the wire
                if (attr.data.len >= 2) {
                    attrs.vlan_proto = std.mem.readInt(u16, attr.data[0..2], .big);
                }
            },
            nl.IFLA_VLAN_FLAGS => {
                if (attr.data.len >= @sizeOf(nl.VlanFlagsPayload)) {
                    const payload = nl.bytesAsValue(nl.VlanFlagsPayload, attr.data);
                    attrs.vlan_flags = payload.flags;
                    attrs.vlan_flags_mask = payload.mask;
                }
            },
            nl.IFLA_VLAN_INGRESS_QOS => {
                attrs.vlan_ingress_qos_len = parseVlanQos(attr.data, &attrs.vlan_ingress_qos);
            },
            nl.IFLA_VLAN_EGRESS_QOS => {
                attrs.vlan_egress_qos_len = parseVlanQos(attr.data, &attrs.vlan_egress_qos);
            },
            else => {},
        }
    }
}

// Entries beyond the capacity of `out` are dropped.
fn parseVlanQos(data: []const u8, out: []types.VlanQosMapping) u8 {
    var len: u8 = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        if (attr.type_ != IFLA_VLAN_QOS_MAPPING or attr.data.len < @sizeOf(types.VlanQosMapping)) continue;
        if (len == out.len) break;
        out[len] = nl.bytesAsValue(types.VlanQosMapping, attr.data);
        len += 1;
    }
    return len;
}

fn parseBondData(data: []const u8, attrs: *types.LinkAttrs) void {
    parseFields(data, attrs, &bond_fields);
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_BOND_ARP_IP_TARGET => {
                // Targets beyond types.max_bond_arp_targets are dropped.
                attrs.bond_arp_ip_targets_len = 0;
                var targets = nl.parseAttrs(attr.data);
                while (targets.next()) |target| {
                    if (target.data.len < 4) continue;
                    if (attrs.bond_arp_ip_targets_len == types.max_bond_arp_targets) break;
                    attrs.bond_arp_ip_targets[attrs.bond_arp_ip_targets_len] = target.data[0..4].*;
                    attrs.bond_arp_ip_targets_len += 1;
                }
            },
            IFLA_BOND_AD_INFO => {
                var info = types.BondAdInfo{};
                parseFields(attr.data, &info, &bond_ad_info_fields);
                attrs.bond_ad_info = info;
            },
            else => {},
        }
    }
}

fn parseMacvlanData(data: []const u8, attrs: *types.LinkAttrs) void {
    parseFields(data, attrs, &macvlan_fields);
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_MACVLAN_MODE => {
                if (attr.data.len >= 4) attrs.macvlan_mode = @fromBackingInt(nl.readUint32(attr.data));
            },
            IFLA_MACVLAN_MACADDR_DATA => {
                // Addresses beyond types.max_macvlan_mac_addrs are dropped;
                // macvlan_mac_addr_count still tells how many there are.
                attrs.macvlan_mac_addrs_len = 0;
                var macs = nl.parseAttrs(attr.data);
                while (macs.next()) |mac| {
                    if (mac.type_ != IFLA_MACVLAN_MACADDR or mac.data.len < 6) continue;
                    if (attrs.macvlan_mac_addrs_len == types.max_macvlan_mac_addrs) break;
                    attrs.macvlan_mac_addrs[attrs.macvlan_mac_addrs_len] = mac.data[0..6].*;
                    attrs.macvlan_mac_addrs_len += 1;
                }
            },
            else => {},
        }
    }
}

// A UDP source port range: two ports in network byte order.
fn parsePortRange(data: []const u8, low: *u16, high: *u16) void {
    if (data.len < 4) return;
    low.* = std.mem.readInt(u16, data[0..2], .big);
    high.* = std.mem.readInt(u16, data[2..4], .big);
}

fn parseVxlanData(data: []const u8, attrs: *types.LinkAttrs) void {
    parseFields(data, attrs, &vxlan_fields);
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_VXLAN_ID => {
                if (attr.data.len >= 4) attrs.vxlan_id = nl.readUint32(attr.data);
            },
            nl.IFLA_VXLAN_LOCAL, nl.IFLA_VXLAN_LOCAL6 => {
                attrs.vxlan_local = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.IFLA_VXLAN_GROUP, nl.IFLA_VXLAN_GROUP6 => {
                attrs.vxlan_group = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.IFLA_VXLAN_PORT_RANGE => parsePortRange(attr.data, &attrs.vxlan_port_low, &attrs.vxlan_port_high),
            else => {},
        }
    }
}

fn parseGeneveData(data: []const u8, attrs: *types.LinkAttrs) void {
    parseFields(data, attrs, &geneve_fields);
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_GENEVE_ID => {
                if (attr.data.len >= 4) attrs.geneve_id = nl.readUint32(attr.data);
            },
            IFLA_GENEVE_REMOTE, IFLA_GENEVE_REMOTE6 => {
                attrs.geneve_remote = nl.Address.fromSlice(attr.data) catch null;
            },
            IFLA_GENEVE_PORT_RANGE => parsePortRange(attr.data, &attrs.geneve_port_low, &attrs.geneve_port_high),
            else => {},
        }
    }
}

fn parseIptunData(data: []const u8, attrs: *types.LinkAttrs) void {
    parseFields(data, attrs, &iptun_fields);
    if (attrs.link_type == .ip6tnl) {
        parseFields(data, attrs, &iptun_v6_fields);
    } else {
        parseFields(data, attrs, &iptun_v4_fields);
    }
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_IPTUN_LOCAL => attrs.iptun_local = nl.Address.fromSlice(attr.data) catch null,
            IFLA_IPTUN_REMOTE => attrs.iptun_remote = nl.Address.fromSlice(attr.data) catch null,
            IFLA_IPTUN_COLLECT_METADATA => attrs.iptun_flow_based = true,
            else => {},
        }
    }
}

fn parseVtiData(data: []const u8, attrs: *types.LinkAttrs) void {
    parseFields(data, attrs, &vti_fields);
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_VTI_LOCAL => attrs.vti_local = nl.Address.fromSlice(attr.data) catch null,
            IFLA_VTI_REMOTE => attrs.vti_remote = nl.Address.fromSlice(attr.data) catch null,
            else => {},
        }
    }
}

fn parseGtpData(data: []const u8, attrs: *types.LinkAttrs) void {
    parseFields(data, attrs, &gtp_fields);
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_GTP_FD0 => {
                if (attr.data.len >= 4) attrs.gtp_fd0 = nl.readInt32(attr.data);
            },
            IFLA_GTP_FD1 => {
                if (attr.data.len >= 4) attrs.gtp_fd1 = nl.readInt32(attr.data);
            },
            else => {},
        }
    }
}

// Kernel layouts of the CAN attributes that are structures.
const CanBittiming = extern struct {
    bitrate: u32,
    sample_point: u32,
    tq: u32,
    prop_seg: u32,
    phase_seg1: u32,
    phase_seg2: u32,
    sjw: u32,
    brp: u32,
};

const CanBittimingConst = extern struct {
    name: [16]u8,
    tseg1_min: u32,
    tseg1_max: u32,
    tseg2_min: u32,
    tseg2_max: u32,
    sjw_max: u32,
    brp_min: u32,
    brp_max: u32,
    brp_inc: u32,
};

const CanCtrlMode = extern struct { mask: u32, flags: u32 };
const CanBerrCounter = extern struct { txerr: u16, rxerr: u16 };

fn parseCanData(data: []const u8) types.CanInfo {
    var can = types.CanInfo{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            IFLA_CAN_BITTIMING => {
                if (attr.data.len < @sizeOf(CanBittiming)) continue;
                const bt = nl.bytesAsValue(CanBittiming, attr.data);
                can.bitrate = bt.bitrate;
                can.sample_point = bt.sample_point;
                can.time_quanta = bt.tq;
                can.propagation_segment = bt.prop_seg;
                can.phase_segment1 = bt.phase_seg1;
                can.phase_segment2 = bt.phase_seg2;
                can.sync_jump_width = bt.sjw;
                can.bitrate_prescaler = bt.brp;
            },
            IFLA_CAN_BITTIMING_CONST => {
                if (attr.data.len < @sizeOf(CanBittimingConst)) continue;
                const btc = nl.bytesAsValue(CanBittimingConst, attr.data);
                const name_len = std.mem.indexOfScalar(u8, &btc.name, 0) orelse btc.name.len;
                can.name = btc.name;
                can.name_len = @intCast(name_len);
                can.time_segment1_min = btc.tseg1_min;
                can.time_segment1_max = btc.tseg1_max;
                can.time_segment2_min = btc.tseg2_min;
                can.time_segment2_max = btc.tseg2_max;
                can.sync_jump_width_max = btc.sjw_max;
                can.bitrate_prescaler_min = btc.brp_min;
                can.bitrate_prescaler_max = btc.brp_max;
                can.bitrate_prescaler_inc = btc.brp_inc;
            },
            IFLA_CAN_CLOCK => {
                if (attr.data.len >= 4) can.clock_frequency = nl.readUint32(attr.data);
            },
            IFLA_CAN_STATE => {
                if (attr.data.len >= 4) can.state = nl.readUint32(attr.data);
            },
            IFLA_CAN_CTRLMODE => {
                if (attr.data.len < @sizeOf(CanCtrlMode)) continue;
                const mode = nl.bytesAsValue(CanCtrlMode, attr.data);
                can.mask = mode.mask;
                can.flags = mode.flags;
            },
            IFLA_CAN_BERR_COUNTER => {
                if (attr.data.len < @sizeOf(CanBerrCounter)) continue;
                const berr = nl.bytesAsValue(CanBerrCounter, attr.data);
                can.tx_error = berr.txerr;
                can.rx_error = berr.rxerr;
            },
            IFLA_CAN_RESTART_MS => {
                if (attr.data.len >= 4) can.restart_ms = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
    return can;
}

fn parseGreData(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_GRE_LINK => {
                if (attr.data.len >= 4) attrs.gre_link = nl.readUint32(attr.data);
            },
            nl.IFLA_GRE_IKEY => {
                if (attr.data.len >= 4) attrs.gre_ikey = std.mem.readInt(u32, attr.data[0..4], .big);
            },
            nl.IFLA_GRE_OKEY => {
                if (attr.data.len >= 4) attrs.gre_okey = std.mem.readInt(u32, attr.data[0..4], .big);
            },
            nl.IFLA_GRE_LOCAL => {
                attrs.gre_local = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.IFLA_GRE_REMOTE => {
                attrs.gre_remote = nl.Address.fromSlice(attr.data) catch null;
            },
            nl.IFLA_GRE_IFLAGS => {
                if (attr.data.len >= 2) attrs.gre_iflags = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_OFLAGS => {
                if (attr.data.len >= 2) attrs.gre_oflags = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_TTL => {
                if (attr.data.len >= 1) attrs.gre_ttl = attr.data[0];
            },
            nl.IFLA_GRE_TOS => {
                if (attr.data.len >= 1) attrs.gre_tos = attr.data[0];
            },
            nl.IFLA_GRE_PMTUDISC => {
                if (attr.data.len >= 1) attrs.gre_pmtudisc = attr.data[0];
            },
            nl.IFLA_GRE_ENCAP_TYPE => {
                if (attr.data.len >= 2) attrs.gre_encap_type = nl.readUint16(attr.data);
            },
            nl.IFLA_GRE_ENCAP_FLAGS => {
                if (attr.data.len >= 2) attrs.gre_encap_flags = nl.readUint16(attr.data);
            },
            nl.IFLA_GRE_ENCAP_SPORT => {
                if (attr.data.len >= 2) attrs.gre_encap_sport = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_ENCAP_DPORT => {
                if (attr.data.len >= 2) attrs.gre_encap_dport = std.mem.readInt(u16, attr.data[0..2], .big);
            },
            nl.IFLA_GRE_COLLECT_METADATA => {
                attrs.gre_flow_based = true;
            },
            nl.IFLA_GRE_IGNORE_DF => {
                if (attr.data.len >= 1) attrs.gre_ignore_df = attr.data[0] != 0;
            },
            nl.IFLA_GRE_FLOWINFO => {
                if (attr.data.len >= 4) attrs.gre_flowinfo = std.mem.readInt(u32, attr.data[0..4], .big);
            },
            nl.IFLA_GRE_FLAGS => {
                if (attr.data.len >= 4) attrs.gre_tnl_flags = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
}

fn parseNetkitData(data: []const u8, attrs: *types.LinkAttrs) void {
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_NETKIT_PRIMARY => {
                if (attr.data.len >= 1) attrs.netkit_primary = attr.data[0] != 0;
            },
            nl.IFLA_NETKIT_MODE => {
                if (attr.data.len >= 4) attrs.netkit_mode = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_POLICY => {
                if (attr.data.len >= 4) attrs.netkit_policy = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_PEER_POLICY => {
                if (attr.data.len >= 4) attrs.netkit_peer_policy = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_SCRUB => {
                if (attr.data.len >= 4) attrs.netkit_scrub = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_PEER_SCRUB => {
                if (attr.data.len >= 4) attrs.netkit_peer_scrub = @fromBackingInt(nl.readUint32(attr.data));
            },
            nl.IFLA_NETKIT_HEADROOM => {
                if (attr.data.len >= 2) attrs.netkit_headroom = nl.readUint16(attr.data);
            },
            nl.IFLA_NETKIT_TAILROOM => {
                if (attr.data.len >= 2) attrs.netkit_tailroom = nl.readUint16(attr.data);
            },
            else => {},
        }
    }
}

fn parseTuntapData(data: []const u8, attrs: *types.LinkAttrs) void {
    var flags: u16 = 0;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            nl.IFLA_TUN_OWNER => {
                if (attr.data.len >= 4) attrs.tuntap_owner = nl.readUint32(attr.data);
            },
            nl.IFLA_TUN_GROUP => {
                if (attr.data.len >= 4) attrs.tuntap_group = nl.readUint32(attr.data);
            },
            nl.IFLA_TUN_TYPE => {
                if (attr.data.len >= 1) attrs.tuntap_mode = @fromBackingInt(attr.data[0]);
            },
            nl.IFLA_TUN_PI => {
                // The attribute reports packet info as enabled; the flag
                // expresses its absence.
                if (attr.data.len >= 1 and attr.data[0] == 0) flags |= nl.IFF_NO_PI;
            },
            nl.IFLA_TUN_VNET_HDR => {
                if (attr.data.len >= 1 and attr.data[0] != 0) flags |= nl.IFF_VNET_HDR;
            },
            nl.IFLA_TUN_PERSIST => {
                if (attr.data.len >= 1) attrs.tuntap_non_persist = attr.data[0] == 0;
            },
            nl.IFLA_TUN_MULTI_QUEUE => {
                if (attr.data.len >= 1 and attr.data[0] != 0) flags |= nl.IFF_MULTI_QUEUE;
            },
            nl.IFLA_TUN_NUM_QUEUES => {
                if (attr.data.len >= 4) attrs.tuntap_queues = @truncate(nl.readUint32(attr.data));
            },
            nl.IFLA_TUN_NUM_DISABLED_QUEUES => {
                if (attr.data.len >= 4) attrs.tuntap_disabled_queues = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
    attrs.tuntap_flags = flags;
}

// linkTuntapAddQueues attaches further queues to an existing multi-queue
// TUN/TAP device, one per entry of `fds_out`. `attrs` names the device and
// carries its mode and flags, as linkByName reports them. The descriptors
// belong to the caller; closing one detaches its queue.
pub fn linkTuntapAddQueues(attrs: *const types.LinkAttrs, fds_out: []linux.fd_t) LinkAddError!void {
    if (attrs.name_truncated or attrs.name_len >= nl.IFNAMSIZ) return error.NameTooLong;
    const name = attrs.getName();
    if (name.len == 0 or fds_out.len == 0) return error.InvalidArgument;

    // The device exists, so exclusive creation cannot succeed.
    const flags = tuntapIfFlags(attrs) & ~nl.IFF_TUN_EXCL;
    if (flags & nl.IFF_MULTI_QUEUE == 0) return error.InvalidArgument;

    var req: TunIfReq = .{ .flags = flags };
    @memcpy(req.name[0..name.len], name);

    var opened: usize = 0;
    errdefer for (fds_out[0..opened]) |fd| {
        _ = linux.close(fd);
    };

    for (fds_out) |*slot| {
        const open_rc = linux.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(open_rc) != .SUCCESS) return error.TunOpenFailed;
        const fd: linux.fd_t = @intCast(open_rc);
        slot.* = fd;
        opened += 1;

        var iter_req = req;
        if (linux.errno(linux.ioctl(fd, TUNSETIFF, @intFromPtr(&iter_req))) != .SUCCESS) {
            return error.TunIoctlFailed;
        }
    }
}

// linkSetXdpFd attaches an XDP program to a link. `fd` must refer to a
// program loaded with bpf(BPF_PROG_LOAD) of type BPF_PROG_TYPE_XDP; -1
// detaches the current program.
// Equivalent to: `ip link set $link xdp fd $fd`
pub fn linkSetXdpFd(sock: *nl.NetlinkSocket, index: i32, fd: i32) LinkAddError!void {
    return linkSetXdpFdWithFlags(sock, index, fd, 0);
}

// linkSetXdpFdWithFlags attaches an XDP program with XDP_FLAGS_* options,
// for example to pick driver or generic mode.
pub fn linkSetXdpFdWithFlags(sock: *nl.NetlinkSocket, index: i32, fd: i32, flags: u32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);
    buildSetXdpRequest(&req, index, fd, flags);

    try req.executeDiscard(sock);
}

// Fill `req` with the RTM_SETLINK payload that attaches an XDP program.
pub fn buildSetXdpRequest(req: *nl.NetlinkRequest, index: i32, fd: i32, flags: u32) void {
    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    var buf: [16]u8 = undefined;
    var off = appendAttr(&buf, 0, nl.IFLA_XDP_FD, &nl.uint32Attr(@bitCast(fd)));
    if (flags != 0) off = appendAttr(&buf, off, nl.IFLA_XDP_FLAGS, &nl.uint32Attr(flags));

    var xdp_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_XDP | nl.NLA_F_NESTED, buf[0..off]);
    defer xdp_attr.deinit();
    req.addRtAttr(&xdp_attr);
}

// linkSetUp brings a link up.
// Equivalent to: `ip link set $link up`
pub fn linkSetUp(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .flags = nl.IFF_UP,
        .change = nl.IFF_UP,
    };
    req.addData(std.mem.asBytes(&msg));

    try req.executeDiscard(sock);
}

// linkSetDown brings a link down.
// Equivalent to: `ip link set $link down`
pub fn linkSetDown(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_NEWLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .change = nl.IFF_UP,
    };
    req.addData(std.mem.asBytes(&msg));

    try req.executeDiscard(sock);
}

// linkSetMTU sets the MTU of a link.
// Equivalent to: `ip link set $link mtu $mtu`
pub fn linkSetMTU(sock: *nl.NetlinkSocket, index: i32, mtu: u32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    const mtu_val = nl.uint32Attr(mtu);
    var mtu_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_MTU, &mtu_val);
    defer mtu_attr.deinit();
    req.addRtAttr(&mtu_attr);

    try req.executeDiscard(sock);
}

// linkSetName renames a link.
// Equivalent to: `ip link set $link name $name`
pub fn linkSetName(sock: *nl.NetlinkSocket, index: i32, name: []const u8) LinkAddError!void {
    // The kernel acknowledges an empty name without renaming the link.
    if (name.len == 0) return error.InvalidArgument;
    if (name.len >= nl.IFNAMSIZ) return error.NameTooLong;

    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    var name_buf: [nl.IFNAMSIZ]u8 = @splat(0);
    @memcpy(name_buf[0..name.len], name);

    var name_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_IFNAME, name_buf[0 .. name.len + 1]);
    defer name_attr.deinit();
    req.addRtAttr(&name_attr);

    try req.executeDiscard(sock);
}

// linkSetMaster assigns a master device.
// Equivalent to: `ip link set $link master $master`
pub fn linkSetMaster(sock: *nl.NetlinkSocket, index: i32, master_index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    const val = nl.uint32Attr(@bitCast(master_index));
    var attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_MASTER, &val);
    defer attr.deinit();
    req.addRtAttr(&attr);

    try req.executeDiscard(sock);
}

// linkSetNoMaster removes the master device.
// Equivalent to: `ip link set $link nomaster`
pub fn linkSetNoMaster(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    return linkSetMaster(sock, index, 0);
}

// linkSetARPOff disables ARP on a link.
pub fn linkSetARPOff(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .flags = nl.IFF_NOARP,
        .change = nl.IFF_NOARP,
    };
    req.addData(std.mem.asBytes(&msg));

    try req.executeDiscard(sock);
}

// linkSetARPOn enables ARP on a link.
pub fn linkSetARPOn(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .change = nl.IFF_NOARP,
    };
    req.addData(std.mem.asBytes(&msg));

    try req.executeDiscard(sock);
}

// linkSetPromiscOn enables promiscuous mode.
pub fn linkSetPromiscOn(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .flags = nl.IFF_PROMISC,
        .change = nl.IFF_PROMISC,
    };
    req.addData(std.mem.asBytes(&msg));

    try req.executeDiscard(sock);
}

// linkSetPromiscOff disables promiscuous mode.
pub fn linkSetPromiscOff(sock: *nl.NetlinkSocket, index: i32) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
        .change = nl.IFF_PROMISC,
    };
    req.addData(std.mem.asBytes(&msg));

    try req.executeDiscard(sock);
}

// linkSetHardwareAddr sets the hardware (MAC) address.
pub fn linkSetHardwareAddr(sock: *nl.NetlinkSocket, index: i32, hw_addr: [6]u8) LinkAddError!void {
    var req = nl.NetlinkRequest.init(nl.RTM_SETLINK, nl.NLM_F_ACK);

    var msg = nl.IfInfoMsg{
        .family = nl.FAMILY_ALL,
        .index = index,
    };
    req.addData(std.mem.asBytes(&msg));

    var hw_attr = nl.RtAttr.init(std.heap.page_allocator, nl.IFLA_ADDRESS, &hw_addr);
    defer hw_attr.deinit();
    req.addRtAttr(&hw_attr);

    try req.executeDiscard(sock);
}
