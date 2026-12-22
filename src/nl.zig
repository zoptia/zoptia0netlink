const std = @import("std");
const linux = std.os.linux;
const mem = std.mem;
const native_endian = @import("builtin").target.cpu.arch.endian();

pub const FAMILY_ALL: u8 = linux.AF.UNSPEC;
pub const FAMILY_V4: u8 = linux.AF.INET;
pub const FAMILY_V6: u8 = linux.AF.INET6;
pub const FAMILY_MPLS: u8 = 28; // AF_MPLS

pub const RECEIVE_BUFFER_SIZE: usize = 65536;
pub const PID_KERNEL: u32 = 0;

pub const NETLINK_ROUTE: u32 = 0;
pub const NETLINK_XFRM: u32 = 6;
pub const NETLINK_NETFILTER: u32 = 12;
pub const NETLINK_GENERIC: u32 = 16;
pub const NETLINK_GET_STRICT_CHK: u32 = 12;
pub const NETLINK_EXT_ACK: u32 = 11;
pub const SOL_NETLINK: u32 = 270;
pub const NETLINK_ADD_MEMBERSHIP: u32 = 1;
pub const NETLINK_DROP_MEMBERSHIP: u32 = 2;

// rtnetlink multicast groups (enum rtnetlink_groups), for
// `NetlinkSocket.subscribe` and `addMembership`.
pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_NOTIFY: u32 = 2;
pub const RTNLGRP_NEIGH: u32 = 3;
pub const RTNLGRP_TC: u32 = 4;
pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV4_MROUTE: u32 = 6;
pub const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub const RTNLGRP_IPV4_RULE: u32 = 8;
pub const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub const RTNLGRP_IPV6_MROUTE: u32 = 10;
pub const RTNLGRP_IPV6_ROUTE: u32 = 11;
pub const RTNLGRP_IPV6_IFINFO: u32 = 12;
pub const RTNLGRP_IPV6_PREFIX: u32 = 18;
pub const RTNLGRP_IPV6_RULE: u32 = 19;
pub const RTNLGRP_NEXTHOP: u32 = 32;

pub const MAX_DUMP_RETRIES: u8 = 10;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_DUMP_INTR: u16 = 0x0010;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_APPEND: u16 = 0x0800;
pub const NLM_F_CAPPED: u16 = 0x0100;
pub const NLM_F_ACK_TLVS: u16 = 0x0200;

pub const NLMSG_NOOP: u16 = 0x1;
pub const NLMSG_ERROR: u16 = 0x2;
pub const NLMSG_DONE: u16 = 0x3;
pub const NLMSG_OVERRUN: u16 = 0x4;

pub const NLMSG_ALIGNTO: u32 = 4;
pub const NLMSG_HDRLEN: u32 = nlmsgAlign(@sizeOf(NlMsgHdr));

pub const RTA_ALIGNTO: u32 = 4;

// RTM message types
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;
pub const RTM_NEWQDISC: u16 = 36;
pub const RTM_DELQDISC: u16 = 37;
pub const RTM_GETQDISC: u16 = 38;
pub const RTM_NEWTCLASS: u16 = 40;
pub const RTM_DELTCLASS: u16 = 41;
pub const RTM_GETTCLASS: u16 = 42;
pub const RTM_NEWTFILTER: u16 = 44;
pub const RTM_DELTFILTER: u16 = 45;
pub const RTM_GETTFILTER: u16 = 46;
pub const RTM_NEWCHAIN: u16 = 100;
pub const RTM_DELCHAIN: u16 = 101;
pub const RTM_GETCHAIN: u16 = 102;
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;

// IFLA attribute types
pub const IFLA_UNSPEC: u16 = 0;
pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_BROADCAST: u16 = 2;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_QDISC: u16 = 6;
pub const IFLA_STATS: u16 = 7;
pub const IFLA_COST: u16 = 8;
pub const IFLA_PRIORITY: u16 = 9;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_WIRELESS: u16 = 11;
pub const IFLA_PROTINFO: u16 = 12;
pub const IFLA_TXQLEN: u16 = 13;
pub const IFLA_MAP: u16 = 14;
pub const IFLA_WEIGHT: u16 = 15;
pub const IFLA_OPERSTATE: u16 = 16;
pub const IFLA_LINKMODE: u16 = 17;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_NET_NS_PID: u16 = 19;
pub const IFLA_IFALIAS: u16 = 20;
pub const IFLA_NUM_VF: u16 = 21;
pub const IFLA_VFINFO_LIST: u16 = 22;
pub const IFLA_STATS64: u16 = 23;
pub const IFLA_VF_PORTS: u16 = 24;
pub const IFLA_PORT_SELF: u16 = 25;
pub const IFLA_AF_SPEC: u16 = 26;
pub const IFLA_GROUP: u16 = 27;
pub const IFLA_NET_NS_FD: u16 = 28;
pub const IFLA_EXT_MASK: u16 = 29;
pub const IFLA_PROMISCUITY: u16 = 30;
pub const IFLA_NUM_TX_QUEUES: u16 = 31;
pub const IFLA_NUM_RX_QUEUES: u16 = 32;
pub const IFLA_CARRIER: u16 = 33;
pub const IFLA_PHYS_PORT_ID: u16 = 34;
pub const IFLA_CARRIER_CHANGES: u16 = 35;
pub const IFLA_PHYS_SWITCH_ID: u16 = 36;
pub const IFLA_LINK_NETNSID: u16 = 37;
pub const IFLA_PHYS_PORT_NAME: u16 = 38;
pub const IFLA_PROTO_DOWN: u16 = 39;
pub const IFLA_GSO_MAX_SEGS: u16 = 40;
pub const IFLA_GSO_MAX_SIZE: u16 = 41;
pub const IFLA_PAD: u16 = 42;
pub const IFLA_XDP: u16 = 43;
pub const IFLA_EVENT: u16 = 44;
pub const IFLA_NEW_NETNSID: u16 = 45;
pub const IFLA_IF_NETNSID: u16 = 46;
pub const IFLA_PERM_ADDRESS: u16 = 54;
pub const IFLA_PARENT_DEV_NAME: u16 = 56;
pub const IFLA_PARENT_DEV_BUS_NAME: u16 = 57;
pub const IFLA_GRO_MAX_SIZE: u16 = 58;
pub const IFLA_TSO_MAX_SIZE: u16 = 59;
pub const IFLA_TSO_MAX_SEGS: u16 = 60;
pub const IFLA_ALLMULTI: u16 = 61;
pub const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
pub const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
pub const IFLA_ALT_IFNAME: u16 = 53;
// Generic headroom/tailroom (query-only, Linux 6.x).
pub const IFLA_HEADROOM: u16 = 0x44;
pub const IFLA_TAILROOM: u16 = 0x45;

// IFLA_INFO attribute types
pub const IFLA_INFO_UNSPEC: u16 = 0;
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;
pub const IFLA_INFO_XSTATS: u16 = 3;
pub const IFLA_INFO_SLAVE_KIND: u16 = 4;
pub const IFLA_INFO_SLAVE_DATA: u16 = 5;

// VLAN-specific attributes (inside IFLA_INFO_DATA for kind "vlan").
pub const IFLA_VLAN_UNSPEC: u16 = 0;
pub const IFLA_VLAN_ID: u16 = 1;
pub const IFLA_VLAN_FLAGS: u16 = 2;
pub const IFLA_VLAN_EGRESS_QOS: u16 = 3;
pub const IFLA_VLAN_INGRESS_QOS: u16 = 4;
pub const IFLA_VLAN_PROTOCOL: u16 = 5;
pub const VLAN_FLAG_REORDER_HDR: u32 = 0x1;
pub const VLAN_FLAG_GVRP: u32 = 0x2;
pub const VLAN_FLAG_LOOSE_BINDING: u32 = 0x4;
pub const VLAN_FLAG_MVRP: u32 = 0x8;
pub const VLAN_FLAG_BRIDGE_BINDING: u32 = 0x10;
// IFLA_VLAN_FLAGS payload is {flags:u32, mask:u32}.
pub const VlanFlagsPayload = extern struct {
    flags: u32,
    mask: u32,
};

// GRE-specific attributes (kinds "gre" and "gretap").
pub const IFLA_GRE_UNSPEC: u16 = 0;
pub const IFLA_GRE_LINK: u16 = 1;
pub const IFLA_GRE_IFLAGS: u16 = 2;
pub const IFLA_GRE_OFLAGS: u16 = 3;
pub const IFLA_GRE_IKEY: u16 = 4;
pub const IFLA_GRE_OKEY: u16 = 5;
pub const IFLA_GRE_LOCAL: u16 = 6;
pub const IFLA_GRE_REMOTE: u16 = 7;
pub const IFLA_GRE_TTL: u16 = 8;
pub const IFLA_GRE_TOS: u16 = 9;
pub const IFLA_GRE_PMTUDISC: u16 = 10;
pub const IFLA_GRE_ENCAP_LIMIT: u16 = 11;
pub const IFLA_GRE_FLOWINFO: u16 = 12;
pub const IFLA_GRE_FLAGS: u16 = 13;
pub const IFLA_GRE_ENCAP_TYPE: u16 = 14;
pub const IFLA_GRE_ENCAP_FLAGS: u16 = 15;
pub const IFLA_GRE_ENCAP_SPORT: u16 = 16;
pub const IFLA_GRE_ENCAP_DPORT: u16 = 17;
pub const IFLA_GRE_COLLECT_METADATA: u16 = 18;
pub const IFLA_GRE_IGNORE_DF: u16 = 19;

// XDP attributes nested in IFLA_XDP.
pub const IFLA_XDP_FD: u16 = 1;
pub const IFLA_XDP_ATTACHED: u16 = 2;
pub const IFLA_XDP_FLAGS: u16 = 3;
pub const IFLA_XDP_PROG_ID: u16 = 4;

// XDP attach flags (IFLA_XDP_FLAGS).
pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
pub const XDP_FLAGS_HW_MODE: u32 = 1 << 3;
pub const XDP_FLAGS_REPLACE: u32 = 1 << 4;

// GRE header flag carried in IFLA_GRE_IFLAGS / IFLA_GRE_OFLAGS (host order
// value; the attributes themselves are big-endian on the wire).
pub const GRE_KEY: u16 = 0x2000;

// netkit-specific attributes (kind "netkit").
pub const IFLA_NETKIT_UNSPEC: u16 = 0;
pub const IFLA_NETKIT_PEER_INFO: u16 = 1;
pub const IFLA_NETKIT_PRIMARY: u16 = 2;
pub const IFLA_NETKIT_POLICY: u16 = 3;
pub const IFLA_NETKIT_PEER_POLICY: u16 = 4;
pub const IFLA_NETKIT_MODE: u16 = 5;
pub const IFLA_NETKIT_SCRUB: u16 = 6;
pub const IFLA_NETKIT_PEER_SCRUB: u16 = 7;
pub const IFLA_NETKIT_HEADROOM: u16 = 8;
pub const IFLA_NETKIT_TAILROOM: u16 = 9;

// TUN/TAP attributes reported by the kernel (kind "tun", read-only).
pub const IFLA_TUN_UNSPEC: u16 = 0;
pub const IFLA_TUN_OWNER: u16 = 1;
pub const IFLA_TUN_GROUP: u16 = 2;
pub const IFLA_TUN_TYPE: u16 = 3;
pub const IFLA_TUN_PI: u16 = 4;
pub const IFLA_TUN_VNET_HDR: u16 = 5;
pub const IFLA_TUN_PERSIST: u16 = 6;
pub const IFLA_TUN_MULTI_QUEUE: u16 = 7;
pub const IFLA_TUN_NUM_QUEUES: u16 = 8;
pub const IFLA_TUN_NUM_DISABLED_QUEUES: u16 = 9;

// TUNSETIFF flags.
pub const IFF_TUN: u16 = 0x0001;
pub const IFF_TAP: u16 = 0x0002;
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
pub const IFF_NO_PI: u16 = 0x1000;
pub const IFF_ONE_QUEUE: u16 = 0x2000;
pub const IFF_VNET_HDR: u16 = 0x4000;
pub const IFF_TUN_EXCL: u16 = 0x8000;
pub const TUNTAP_DEFAULTS: u16 = IFF_TUN_EXCL | IFF_ONE_QUEUE;
pub const TUNTAP_MULTI_QUEUE_DEFAULTS: u16 = IFF_MULTI_QUEUE | IFF_NO_PI;

// Kernel limit on interface name length, including the trailing NUL.
pub const IFNAMSIZ: usize = 16;

// VXLAN-specific attributes (kind "vxlan").
pub const IFLA_VXLAN_UNSPEC: u16 = 0;
pub const IFLA_VXLAN_ID: u16 = 1;
pub const IFLA_VXLAN_GROUP: u16 = 2;
pub const IFLA_VXLAN_LINK: u16 = 3;
pub const IFLA_VXLAN_LOCAL: u16 = 4;
pub const IFLA_VXLAN_TTL: u16 = 5;
pub const IFLA_VXLAN_TOS: u16 = 6;
pub const IFLA_VXLAN_LEARNING: u16 = 7;
pub const IFLA_VXLAN_AGEING: u16 = 8;
pub const IFLA_VXLAN_LIMIT: u16 = 9;
pub const IFLA_VXLAN_PORT_RANGE: u16 = 10;
pub const IFLA_VXLAN_PROXY: u16 = 11;
pub const IFLA_VXLAN_RSC: u16 = 12;
pub const IFLA_VXLAN_L2MISS: u16 = 13;
pub const IFLA_VXLAN_L3MISS: u16 = 14;
pub const IFLA_VXLAN_PORT: u16 = 15;
pub const IFLA_VXLAN_GROUP6: u16 = 16;
pub const IFLA_VXLAN_LOCAL6: u16 = 17;
pub const IFLA_VXLAN_UDP_CSUM: u16 = 18;
pub const IFLA_VXLAN_UDP_ZERO_CSUM6_TX: u16 = 19;
pub const IFLA_VXLAN_UDP_ZERO_CSUM6_RX: u16 = 20;
pub const IFLA_VXLAN_REMCSUM_TX: u16 = 21;
pub const IFLA_VXLAN_REMCSUM_RX: u16 = 22;
pub const IFLA_VXLAN_GBP: u16 = 23;
pub const IFLA_VXLAN_REMCSUM_NOPARTIAL: u16 = 24;
pub const IFLA_VXLAN_FLOWBASED: u16 = 25;
pub const IFLA_VXLAN_LABEL: u16 = 26;
pub const IFLA_VXLAN_GPE: u16 = 27;
pub const IFLA_VXLAN_TTL_INHERIT: u16 = 28;
pub const IFLA_VXLAN_DF: u16 = 29;
pub const IFLA_VXLAN_VNIFILTER: u16 = 30;
pub const IFLA_VXLAN_LOCALBYPASS: u16 = 31;

// IFA attribute types
pub const IFA_UNSPEC: u16 = 0;
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;
pub const IFA_ANYCAST: u16 = 5;
pub const IFA_CACHEINFO: u16 = 6;
pub const IFA_MULTICAST: u16 = 7;
pub const IFA_FLAGS: u16 = 8;
pub const IFA_PROTO: u16 = 11;

// RTA attribute types
pub const RTA_UNSPEC: u16 = 0;
pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_METRICS: u16 = 8;
pub const RTA_MULTIPATH: u16 = 9;
pub const RTA_PROTOINFO: u16 = 10;
pub const RTA_FLOW: u16 = 11;
pub const RTA_CACHEINFO: u16 = 12;
pub const RTA_SESSION: u16 = 13;
pub const RTA_TABLE: u16 = 15;
pub const RTA_OIF_NH: u16 = 4;
pub const RTA_MARK: u16 = 16;
pub const RTA_MFC_STATS: u16 = 17;
pub const RTA_VIA: u16 = 18;
pub const RTA_NEWDST: u16 = 19;
pub const RTA_PREF: u16 = 20;
pub const RTA_ENCAP_TYPE: u16 = 21;
pub const RTA_ENCAP: u16 = 22;
pub const RTA_EXPIRES: u16 = 23;
pub const RTA_NH_ID: u16 = 30;

// Nexthop object attributes (RTM_*NEXTHOP).
pub const NHA_UNSPEC: u16 = 0;
pub const NHA_ID: u16 = 1;
pub const NHA_GROUP: u16 = 2;
pub const NHA_GROUP_TYPE: u16 = 3;
pub const NHA_BLACKHOLE: u16 = 4;
pub const NHA_OIF: u16 = 5;
pub const NHA_GATEWAY: u16 = 6;
pub const NHA_ENCAP_TYPE: u16 = 7;
pub const NHA_ENCAP: u16 = 8;
pub const NHA_GROUPS: u16 = 9;
pub const NHA_MASTER: u16 = 10;
pub const NHA_FDB: u16 = 11;
pub const NHA_RES_GROUP: u16 = 12;
pub const NHA_RES_BUCKET: u16 = 13;

// Nested attributes of NHA_RES_GROUP.
pub const NHA_RES_GROUP_BUCKETS: u16 = 1;
pub const NHA_RES_GROUP_IDLE_TIMER: u16 = 2;
pub const NHA_RES_GROUP_UNBALANCED_TIMER: u16 = 3;
pub const NHA_RES_GROUP_UNBALANCED_TIME: u16 = 4;

// Nexthop group types (NHA_GROUP_TYPE).
pub const NEXTHOP_GRP_TYPE_MPATH: u16 = 0;
pub const NEXTHOP_GRP_TYPE_RES: u16 = 1;

// LWT tunnel encapsulation types (RTA_ENCAP_TYPE values).
pub const LWTUNNEL_ENCAP_NONE: u16 = 0;
pub const LWTUNNEL_ENCAP_MPLS: u16 = 1;
pub const LWTUNNEL_ENCAP_IP: u16 = 2;
pub const LWTUNNEL_ENCAP_ILA: u16 = 3;
pub const LWTUNNEL_ENCAP_IP6: u16 = 4;
pub const LWTUNNEL_ENCAP_SEG6: u16 = 5;
pub const LWTUNNEL_ENCAP_BPF: u16 = 6;

// IP6 LWT encap inner attributes (RTA_ENCAP with type LWTUNNEL_ENCAP_IP6).
pub const LWTUNNEL_IP6_UNSPEC: u16 = 0;
pub const LWTUNNEL_IP6_ID: u16 = 1;
pub const LWTUNNEL_IP6_DST: u16 = 2;
pub const LWTUNNEL_IP6_SRC: u16 = 3;
pub const LWTUNNEL_IP6_HOPLIMIT: u16 = 4;
pub const LWTUNNEL_IP6_TC: u16 = 5;
pub const LWTUNNEL_IP6_FLAGS: u16 = 6;
pub const LWTUNNEL_IP6_PAD: u16 = 7;
pub const LWTUNNEL_IP6_OPTS: u16 = 8;

// NDA attribute types
pub const NDA_UNSPEC: u16 = 0;
pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;
pub const NDA_CACHEINFO: u16 = 3;
pub const NDA_PROBES: u16 = 4;
pub const NDA_VLAN: u16 = 5;
pub const NDA_PORT: u16 = 6;
pub const NDA_VNI: u16 = 7;
pub const NDA_IFINDEX: u16 = 8;
pub const NDA_MASTER: u16 = 9;
pub const NDA_FLAGS_EXT: u16 = 15;

// Neighbor states
pub const NUD_NONE: u16 = 0x00;
pub const NUD_INCOMPLETE: u16 = 0x01;
pub const NUD_REACHABLE: u16 = 0x02;
pub const NUD_STALE: u16 = 0x04;
pub const NUD_DELAY: u16 = 0x08;
pub const NUD_PROBE: u16 = 0x10;
pub const NUD_FAILED: u16 = 0x20;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;

// Neighbor flags
pub const NTF_USE: u8 = 0x01;
pub const NTF_SELF: u8 = 0x02;
pub const NTF_MASTER: u8 = 0x04;
pub const NTF_PROXY: u8 = 0x08;

// IFF flags
pub const IFF_UP: u32 = 0x1;
pub const IFF_BROADCAST: u32 = 0x2;
pub const IFF_LOOPBACK: u32 = 0x8;
pub const IFF_POINTOPOINT: u32 = 0x10;
pub const IFF_MULTICAST: u32 = 0x1000;
pub const IFF_NOARP: u32 = 0x80;
pub const IFF_PROMISC: u32 = 0x100;
pub const IFF_ALLMULTI: u32 = 0x200;
pub const IFF_RUNNING: u32 = 0x40;
pub const IFF_LOWER_UP: u32 = 0x10000;
pub const IFF_DORMANT: u32 = 0x20000;

// Route protocol values
pub const RTPROT_UNSPEC: u8 = 0;
pub const RTPROT_REDIRECT: u8 = 1;
pub const RTPROT_KERNEL: u8 = 2;
pub const RTPROT_BOOT: u8 = 3;
pub const RTPROT_STATIC: u8 = 4;

// Route scope
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_SITE: u8 = 200;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;
pub const RT_SCOPE_NOWHERE: u8 = 255;

// Route types
pub const RTN_UNSPEC: u8 = 0;
pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const RTN_BROADCAST: u8 = 3;
pub const RTN_BLACKHOLE: u8 = 6;
pub const RTN_UNREACHABLE: u8 = 7;
pub const RTN_PROHIBIT: u8 = 8;

// rtnexthop flags.
pub const RTNH_F_ONLINK: u8 = 4;

// Route table
pub const RT_TABLE_UNSPEC: u8 = 0;
pub const RT_TABLE_MAIN: u8 = 254;
pub const RT_TABLE_LOCAL: u8 = 255;

// ARPHRD types
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_LOOPBACK: u16 = 772;
pub const ARPHRD_NONE: u16 = 0xFFFE;

// NLA flags
pub const NLA_F_NESTED: u16 = 1 << 15;
pub const NLA_F_NET_BYTEORDER: u16 = 1 << 14;

// NLMSGERR attribute types
pub const NLMSGERR_ATTR_UNUSED: u16 = 0;
pub const NLMSGERR_ATTR_MSG: u16 = 1;
pub const NLMSGERR_ATTR_OFFS: u16 = 2;
pub const NLMSGERR_ATTR_COOKIE: u16 = 3;

pub const NlMsgHdr = extern struct {
    len: u32,
    type_: u16,
    flags: u16,
    seq: u32,
    pid: u32,
};

pub const IfInfoMsg = extern struct {
    family: u8,
    _pad: u8 = 0,
    type_: u16 = 0,
    index: i32 = 0,
    flags: u32 = 0,
    change: u32 = 0,
};

pub const IfAddrMsg = extern struct {
    family: u8,
    prefixlen: u8 = 0,
    flags: u8 = 0,
    scope: u8 = 0,
    index: u32 = 0,
};

pub const RtMsg = extern struct {
    family: u8 = 0,
    dst_len: u8 = 0,
    src_len: u8 = 0,
    tos: u8 = 0,
    table: u8 = 0,
    protocol: u8 = 0,
    scope: u8 = 0,
    type_: u8 = 0,
    flags: u32 = 0,
};

pub const NdMsg = extern struct {
    family: u8 = 0,
    pad1: u8 = 0,
    pad2: u16 = 0,
    ifindex: i32 = 0,
    state: u16 = 0,
    flags: u8 = 0,
    type_: u8 = 0,
};

pub const RtAttrHdr = extern struct {
    len: u16,
    type_: u16,
};

// struct tcmsg: fixed header of traffic-control messages (qdisc, class,
// filter, chain).
pub const TcMsg = extern struct {
    family: u8 = 0,
    pad: [3]u8 = @splat(0),
    ifindex: i32 = 0,
    handle: u32 = 0,
    parent: u32 = 0,
    info: u32 = 0,
};

// struct nfgenmsg: fixed header of netfilter netlink messages. res_id is
// big-endian on the wire.
pub const NfGenMsg = extern struct {
    family: u8 = 0,
    version: u8 = 0,
    res_id: u16 = 0,
};

// struct genlmsghdr: fixed header of generic netlink messages.
pub const GenlMsgHdr = extern struct {
    cmd: u8 = 0,
    version: u8 = 0,
    reserved: u16 = 0,
};

// struct nhmsg: fixed header of RTM_*NEXTHOP messages.
pub const NhMsg = extern struct {
    family: u8 = 0,
    scope: u8 = 0,
    protocol: u8 = 0,
    resvd: u8 = 0,
    flags: u32 = 0,
};

// struct rtnexthop: header of each entry inside RTA_MULTIPATH.
pub const RtNexthop = extern struct {
    len: u16 = 0,
    flags: u8 = 0,
    hops: u8 = 0,
    ifindex: i32 = 0,
};

// struct nexthop_grp: one entry of NHA_GROUP. The weight on the wire is the
// real weight minus one.
pub const NexthopGrp = extern struct {
    id: u32 = 0,
    weight: u8 = 0,
    weight_high: u8 = 0,
    resvd2: u16 = 0,
};

pub const IfaCacheInfo = extern struct {
    prefered: u32 = 0,
    valid: u32 = 0,
    cstamp: u32 = 0,
    tstamp: u32 = 0,
};

pub fn nlmsgAlign(len: anytype) u32 {
    const l: u32 = @intCast(len);
    return (l + NLMSG_ALIGNTO - 1) & ~(NLMSG_ALIGNTO - 1);
}

pub fn rtaAlign(len: anytype) u32 {
    const l: u32 = @intCast(len);
    return (l + RTA_ALIGNTO - 1) & ~(RTA_ALIGNTO - 1);
}

pub fn getIPFamily(addr: Address) u8 {
    return switch (addr) {
        .v4 => FAMILY_V4,
        .v6 => FAMILY_V6,
    };
}

pub const Address = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn toBytes(self: *const Address) []const u8 {
        return switch (self.*) {
            .v4 => &self.v4,
            .v6 => &self.v6,
        };
    }

    pub fn fromSlice(data: []const u8) !Address {
        if (data.len == 4) {
            return .{ .v4 = data[0..4].* };
        } else if (data.len == 16) {
            return .{ .v6 = data[0..16].* };
        }
        return error.InvalidAddressLength;
    }

    pub fn eql(self: Address, other: Address) bool {
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| std.mem.eql(u8, &a, &b),
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v4 => false,
                .v6 => |b| std.mem.eql(u8, &a, &b),
            },
        };
    }

    pub fn format(self: Address, writer: anytype) !void {
        switch (self) {
            .v4 => |a| try writer.print("{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }),
            .v6 => |a| {
                var i: usize = 0;
                while (i < 16) : (i += 2) {
                    if (i > 0) try writer.writeAll(":");
                    const val = (@as(u16, a[i]) << 8) | @as(u16, a[i + 1]);
                    try writer.print("{x}", .{val});
                }
            },
        }
    }

    const v4_mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

    // True for an IPv6 address of the form ::ffff:a.b.c.d.
    pub fn isV4Mapped(self: Address) bool {
        return switch (self) {
            .v4 => false,
            .v6 => |a| std.mem.eql(u8, a[0..12], &v4_mapped_prefix),
        };
    }

    // The IPv6 form of the address: an IPv4 address becomes ::ffff:a.b.c.d,
    // an IPv6 address is returned unchanged.
    pub fn toV4Mapped(self: Address) Address {
        return switch (self) {
            .v4 => |a| .{ .v6 = v4_mapped_prefix ++ a },
            .v6 => self,
        };
    }

    // The IPv4 form of a v4-mapped IPv6 address; other addresses are returned
    // unchanged.
    pub fn unmapV4(self: Address) Address {
        return switch (self) {
            .v4 => self,
            .v6 => |a| if (self.isV4Mapped()) .{ .v4 = a[12..16].* } else self,
        };
    }

    pub fn isZero(self: *const Address) bool {
        const bytes = self.toBytes();
        for (bytes) |b| {
            if (b != 0) return false;
        }
        return true;
    }
};

pub const NetlinkSocket = struct {
    fd: linux.fd_t,
    sa: linux.sockaddr.nl,
    seq: u32 = 0,
    // Buffer holding the most recent kernel-provided extack message
    // (populated when NETLINK_EXT_ACK is enabled and the kernel returns one).
    extack_buf: [256]u8 = undefined,
    extack_len: usize = 0,
    // Whether to transparently retry dumps that the kernel marks NLM_F_DUMP_INTR.
    retry_dump_interrupted: bool = true,
    // Whether the kernel honored NETLINK_GET_STRICT_CHK (best-effort; falls back
    // to userspace filtering on older kernels).
    strict_check: bool = false,
    // The errno (positive) of the most recent request the kernel rejected,
    // or 0 if the last request succeeded.
    last_errno: u32 = 0,

    pub fn open(protocol: u32) !NetlinkSocket {
        const sock_rc = linux.socket(
            linux.AF.NETLINK,
            linux.SOCK.RAW | linux.SOCK.CLOEXEC,
            protocol,
        );
        if (linux.errno(sock_rc) != .SUCCESS) return error.SocketOpenFailed;
        const fd: linux.fd_t = @intCast(sock_rc);
        errdefer _ = linux.close(fd);

        var sa = linux.sockaddr.nl{
            .pid = 0,
            .groups = 0,
        };

        const bind_rc = linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.nl));
        if (linux.errno(bind_rc) != .SUCCESS) return error.BindFailed;

        // read back the assigned port id
        var bound_sa: linux.sockaddr.nl = undefined;
        var sa_len: u32 = @sizeOf(linux.sockaddr.nl);
        const rc = linux.getsockname(fd, @ptrCast(&bound_sa), &sa_len);
        if (rc != 0) return error.GetSockNameFailed;
        sa.pid = bound_sa.pid;

        return fromBoundFd(fd, sa);
    }

    // Open a socket that receives the kernel's notifications for the given
    // multicast groups (`RTNLGRP_*` on a NETLINK_ROUTE socket). Read them with
    // `receiveEvents`, or use `subscribe.Subscription` for decoded events.
    // Keep such a socket for notifications only: a request sent on it would
    // find notifications mixed into its replies.
    pub fn subscribe(protocol: u32, groups: []const u32) !NetlinkSocket {
        var sock = try open(protocol);
        errdefer sock.close();
        for (groups) |group| try sock.addMembership(group);
        return sock;
    }

    pub fn addMembership(self: *NetlinkSocket, group: u32) !void {
        return self.setMembership(NETLINK_ADD_MEMBERSHIP, group);
    }

    pub fn dropMembership(self: *NetlinkSocket, group: u32) !void {
        return self.setMembership(NETLINK_DROP_MEMBERSHIP, group);
    }

    fn setMembership(self: *NetlinkSocket, option: u32, group: u32) !void {
        var value: u32 = group;
        const rc = linux.setsockopt(self.fd, SOL_NETLINK, option, @ptrCast(&value), @sizeOf(u32));
        if (linux.errno(rc) != .SUCCESS) return error.MembershipFailed;
    }

    // Wait up to `timeout_ms` milliseconds (null: forever) for the socket to
    // become readable. Returns false on timeout.
    pub fn waitReadable(self: *NetlinkSocket, timeout_ms: ?u31) !bool {
        var fds = [1]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        while (true) {
            const rc = linux.poll(&fds, 1, if (timeout_ms) |ms| @as(i32, ms) else -1);
            switch (linux.errno(rc)) {
                .SUCCESS => return rc != 0,
                .INTR => continue,
                else => return error.RecvFailed,
            }
        }
    }

    // Receive one datagram of notifications into `buf` and return the part
    // of `buf` that holds it; walk it with `messages`. Blocks until one
    // arrives. Errors:
    //   Overrun           the kernel dropped notifications because the socket
    //                     buffer was full; the caller's view may be stale and
    //                     should be rebuilt from a fresh dump
    //   MessageTruncated  `buf` was too small for the datagram
    // Datagrams not sent by the kernel are discarded.
    pub fn receiveEvents(self: *NetlinkSocket, buf: []u8) ![]u8 {
        while (true) {
            var from_sa: linux.sockaddr.nl = undefined;
            var from_len: u32 = @sizeOf(linux.sockaddr.nl);
            // With MSG_TRUNC the kernel reports the real datagram length.
            const rc = linux.recvfrom(self.fd, buf.ptr, buf.len, linux.MSG.TRUNC, @ptrCast(&from_sa), &from_len);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                .NOBUFS => return error.Overrun,
                .AGAIN => return error.WouldBlock,
                else => return error.RecvFailed,
            }
            const n: usize = @intCast(rc);
            if (n > buf.len) return error.MessageTruncated;
            if (from_sa.pid != 0) continue;
            return buf[0..n];
        }
    }

    // Wrap an already-open, already-bound AF_NETLINK socket, for example one
    // opened in another network namespace or received from a supervisor. The
    // port id is read back from the socket. The caller keeps ownership until
    // this returns successfully; afterwards `close` closes the fd.
    pub fn fromFd(fd: linux.fd_t) !NetlinkSocket {
        var bound_sa: linux.sockaddr.nl = undefined;
        var sa_len: u32 = @sizeOf(linux.sockaddr.nl);
        const rc = linux.getsockname(fd, @ptrCast(&bound_sa), &sa_len);
        if (linux.errno(rc) != .SUCCESS) return error.GetSockNameFailed;
        if (sa_len < @sizeOf(linux.sockaddr.nl) or bound_sa.family != linux.AF.NETLINK) {
            return error.NotNetlinkSocket;
        }
        return fromBoundFd(fd, .{ .pid = bound_sa.pid, .groups = 0 });
    }

    fn fromBoundFd(fd: linux.fd_t, sa: linux.sockaddr.nl) NetlinkSocket {
        var sock: NetlinkSocket = .{
            .fd = fd,
            .sa = sa,
        };

        // Best-effort: enable extended ACK so the kernel reports a human-readable
        // error message in NLMSGERR_ATTR_MSG when a request fails. Available
        // since Linux 4.12; ignore errors on older kernels.
        sock.enableExtAck();
        // Best-effort: enable strict-check so kernel-side filters (e.g. ifindex
        // in RTM_GETADDR) are honored. Available since Linux 4.20.
        sock.enableStrictCheck();

        return sock;
    }

    fn enableExtAck(self: *NetlinkSocket) void {
        var one: u32 = 1;
        const ptr: [*]const u8 = @ptrCast(&one);
        const rc = linux.setsockopt(
            self.fd,
            SOL_NETLINK,
            NETLINK_EXT_ACK,
            ptr,
            @sizeOf(u32),
        );
        _ = rc;
    }

    fn enableStrictCheck(self: *NetlinkSocket) void {
        var one: u32 = 1;
        const ptr: [*]const u8 = @ptrCast(&one);
        const rc = linux.setsockopt(
            self.fd,
            SOL_NETLINK,
            NETLINK_GET_STRICT_CHK,
            ptr,
            @sizeOf(u32),
        );
        self.strict_check = (rc == 0);
    }

    pub fn lastExtAck(self: *const NetlinkSocket) []const u8 {
        return self.extack_buf[0..self.extack_len];
    }

    pub fn close(self: *NetlinkSocket) void {
        _ = linux.close(self.fd);
        self.fd = -1;
    }

    pub fn send(self: *NetlinkSocket, data: []const u8) !void {
        var dest_sa = linux.sockaddr.nl{
            .pid = 0,
            .groups = 0,
        };
        while (true) {
            const rc = linux.sendto(
                self.fd,
                data.ptr,
                data.len,
                0,
                @ptrCast(&dest_sa),
                @sizeOf(linux.sockaddr.nl),
            );
            switch (linux.errno(rc)) {
                .SUCCESS => return,
                .INTR => continue,
                else => return error.SendFailed,
            }
        }
    }

    // Receive one datagram into `buf`. A datagram larger than `buf` is lost
    // and reported as MessageTruncated.
    pub fn receive(self: *NetlinkSocket, buf: []u8) !struct { len: usize, pid: u32 } {
        while (true) {
            var from_sa: linux.sockaddr.nl = undefined;
            var from_len: u32 = @sizeOf(linux.sockaddr.nl);
            // With MSG_TRUNC the kernel reports the real datagram length.
            const rc = linux.recvfrom(
                self.fd,
                buf.ptr,
                buf.len,
                linux.MSG.TRUNC,
                @ptrCast(&from_sa),
                &from_len,
            );
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return error.RecvFailed,
            }
            const n: usize = @intCast(rc);
            if (n > buf.len) return error.MessageTruncated;
            if (n < @sizeOf(NlMsgHdr)) return error.ShortRead;
            return .{ .len = n, .pid = from_sa.pid };
        }
    }

    // Sequence numbers wrap around and skip 0, which the kernel uses for
    // messages that answer no request.
    pub fn getNextSeq(self: *NetlinkSocket) u32 {
        self.seq +%= 1;
        if (self.seq == 0) self.seq = 1;
        return self.seq;
    }
};

pub const RtAttr = struct {
    type_: u16,
    data: ?[]const u8 = null,
    children: std.ArrayList(RtAttr),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, attr_type: u16, data: ?[]const u8) RtAttr {
        return .{
            .type_ = attr_type,
            .data = data,
            .children = .empty,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *RtAttr) void {
        for (self.children.items) |*child| {
            child.deinit();
        }
        self.children.deinit(self.allocator);
    }

    pub fn addChild(self: *RtAttr, attr_type: u16, data: ?[]const u8) !*RtAttr {
        try self.children.append(self.allocator, RtAttr.init(self.allocator, attr_type, data));
        return &self.children.items[self.children.items.len - 1];
    }

    pub fn serializedLen(self: *const RtAttr) u32 {
        const data_len: u32 = if (self.data) |d| @as(u32, @intCast(d.len)) else 0;
        if (self.children.items.len == 0) {
            return @sizeOf(RtAttrHdr) + data_len;
        }
        var l: u32 = 0;
        for (self.children.items) |*child| {
            l += rtaAlign(child.serializedLen());
        }
        l += @sizeOf(RtAttrHdr);
        return rtaAlign(l + data_len);
    }

    pub fn serialize(self: *const RtAttr, buf: []u8) u32 {
        const length = self.serializedLen();
        const aligned = rtaAlign(length);
        if (buf.len < aligned) return 0;

        @memset(buf[0..aligned], 0);

        var next: u32 = @sizeOf(RtAttrHdr);
        if (self.data) |d| {
            @memcpy(buf[next..][0..d.len], d);
            next += rtaAlign(@as(u32, @intCast(d.len)));
        }

        for (self.children.items) |*child| {
            const child_len = child.serialize(buf[next..]);
            next += rtaAlign(child_len);
        }

        // write header
        std.mem.writeInt(u16, buf[0..2], @intCast(length), native_endian);
        std.mem.writeInt(u16, buf[2..4], self.type_, native_endian);

        return length;
    }
};

pub const NetlinkRequest = struct {
    hdr: NlMsgHdr,
    data_buf: [4096]u8 = undefined,
    data_len: u32 = 0,
    // Set when a payload or attribute did not fit the buffer. Such a request
    // is incomplete and is refused instead of being sent.
    overflowed: bool = false,

    pub fn init(msg_type: u16, flags: u16) NetlinkRequest {
        return .{
            .hdr = .{
                .len = @sizeOf(NlMsgHdr),
                .type_ = msg_type,
                .flags = NLM_F_REQUEST | flags,
                .seq = 0,
                .pid = 0,
            },
        };
    }

    pub fn addData(self: *NetlinkRequest, data: []const u8) void {
        if (data.len > self.data_buf.len - self.data_len) {
            self.overflowed = true;
            return;
        }
        @memcpy(self.data_buf[self.data_len..][0..data.len], data);
        self.data_len += @intCast(data.len);
    }

    pub fn addRtAttr(self: *NetlinkRequest, attr: *const RtAttr) void {
        // serialize writes nothing and returns 0 when the attribute does not fit.
        const len = attr.serialize(self.data_buf[self.data_len..]);
        if (len == 0) {
            self.overflowed = true;
            return;
        }
        self.data_len += rtaAlign(len);
    }

    pub fn serialize(self: *NetlinkRequest, buf: []u8) u32 {
        const total: u32 = @sizeOf(NlMsgHdr) + self.data_len;
        self.hdr.len = total;

        const hdr_bytes: [*]const u8 = @ptrCast(&self.hdr);
        @memcpy(buf[0..@sizeOf(NlMsgHdr)], hdr_bytes[0..@sizeOf(NlMsgHdr)]);
        if (self.data_len > 0) {
            @memcpy(buf[@sizeOf(NlMsgHdr)..][0..self.data_len], self.data_buf[0..self.data_len]);
        }
        return total;
    }

    // What sending a request and collecting its replies can fail with. Only
    // NetlinkError comes from the kernel rejecting the request; `last_errno`
    // and `lastExtAck` of the socket then hold the reason.
    pub const ExecuteError = error{
        NetlinkError,
        SendFailed,
        RecvFailed,
        ShortRead,
        WrongSenderPid,
        InvalidMessage,
        OutOfMemory,
        DumpInterrupted,
        RequestTooLarge,
    };

    pub fn execute(self: *NetlinkRequest, sock: *NetlinkSocket) ExecuteError![][]u8 {
        return self.executeAlloc(sock, std.heap.page_allocator);
    }

    // Send a request whose reply carries no data of interest, such as one
    // that is only acknowledged.
    pub fn executeDiscard(self: *NetlinkRequest, sock: *NetlinkSocket) ExecuteError!void {
        const allocator = std.heap.page_allocator;
        const result = try self.executeAlloc(sock, allocator);
        for (result) |item| allocator.free(item);
        allocator.free(result);
    }

    // Send the request and return the payloads of its replies, one slice per
    // message, all owned by the caller.
    pub fn executeAlloc(self: *NetlinkRequest, sock: *NetlinkSocket, allocator: std.mem.Allocator) ExecuteError![][]u8 {
        const max_attempts: u8 = if (sock.retry_dump_interrupted) MAX_DUMP_RETRIES else 1;
        var attempt: u8 = 0;
        while (true) {
            attempt += 1;
            const result = self.executeOnce(sock, allocator) catch |err| switch (err) {
                error.DumpInterrupted => {
                    if (attempt >= max_attempts) return err;
                    continue;
                },
                else => return err,
            };
            return result;
        }
    }

    fn executeOnce(self: *NetlinkRequest, sock: *NetlinkSocket, allocator: std.mem.Allocator) ExecuteError![][]u8 {
        if (self.overflowed) return error.RequestTooLarge;
        // Only a rejection by the kernel sets these again.
        sock.last_errno = 0;
        sock.extack_len = 0;
        self.hdr.seq = sock.getNextSeq();
        self.hdr.pid = sock.sa.pid;

        var send_buf: [8192]u8 = undefined;
        const total = self.serialize(&send_buf);
        try sock.send(send_buf[0..total]);

        var results: std.ArrayList([]u8) = .empty;
        errdefer {
            for (results.items) |item| allocator.free(item);
            results.deinit(allocator);
        }

        var recv_buf: [RECEIVE_BUFFER_SIZE]u8 = undefined;
        var dump_interrupted = false;

        while (true) {
            const recv = sock.receive(&recv_buf) catch |err| switch (err) {
                error.MessageTruncated => return error.InvalidMessage,
                else => |e| return e,
            };
            if (recv.pid != PID_KERNEL) return error.WrongSenderPid;

            var offset: usize = 0;
            while (offset + @sizeOf(NlMsgHdr) <= recv.len) {
                // Copy the header out: the receive buffer has no alignment guarantee.
                const hdr = bytesAsValue(NlMsgHdr, recv_buf[offset..]);
                if (hdr.len < @sizeOf(NlMsgHdr) or hdr.len > recv.len - offset) return error.InvalidMessage;

                if (hdr.seq != self.hdr.seq) {
                    offset += nlmsgAlign(hdr.len);
                    continue;
                }

                if (hdr.flags & NLM_F_DUMP_INTR != 0) dump_interrupted = true;

                if (hdr.type_ == NLMSG_DONE) {
                    // The payload of NLMSG_DONE is the dump's return code: a
                    // dump that failed part-way ends with a negative errno
                    // here instead of an NLMSG_ERROR message.
                    if (hdr.len >= @sizeOf(NlMsgHdr) + 4) {
                        const done: i32 = @bitCast(std.mem.readInt(u32, recv_buf[offset + @sizeOf(NlMsgHdr) ..][0..4], native_endian));
                        if (done < 0) {
                            sock.last_errno = @intCast(-@as(i64, done));
                            if (hdr.flags & NLM_F_ACK_TLVS != 0) {
                                captureExtAck(sock, recv_buf[offset + @sizeOf(NlMsgHdr) + 4 .. offset + hdr.len]);
                            }
                            return error.NetlinkError;
                        }
                    }
                    // The errdefer above frees what was collected.
                    if (dump_interrupted) return error.DumpInterrupted;
                    return try results.toOwnedSlice(allocator);
                }

                if (hdr.type_ == NLMSG_ERROR) {
                    if (hdr.len < @sizeOf(NlMsgHdr) + 4) return error.InvalidMessage;
                    const err_bytes = recv_buf[offset + @sizeOf(NlMsgHdr) ..][0..4];
                    const errno: i32 = @bitCast(std.mem.readInt(u32, err_bytes, native_endian));
                    sock.last_errno = if (errno < 0) @intCast(-@as(i64, errno)) else 0;
                    if (errno == 0) {
                        return try results.toOwnedSlice(allocator);
                    }
                    // Capture extack message if the kernel sent one.
                    parseExtAck(sock, recv_buf[offset..][0..hdr.len], hdr.flags);
                    return error.NetlinkError;
                }

                const payload_start = offset + @sizeOf(NlMsgHdr);
                const payload_end = offset + hdr.len;
                if (payload_start < payload_end) {
                    const data = try allocator.dupe(u8, recv_buf[payload_start..payload_end]);
                    errdefer allocator.free(data);
                    try results.append(allocator, data);
                }

                if (hdr.flags & NLM_F_MULTI == 0) {
                    // The errdefer above frees what was collected.
                    if (dump_interrupted) return error.DumpInterrupted;
                    return try results.toOwnedSlice(allocator);
                }

                offset += nlmsgAlign(hdr.len);
            }
        }
    }
};

// Parse an NLMSG_ERROR message and copy the human-readable extack message
// (NLMSGERR_ATTR_MSG) into the socket's extack buffer if present.
fn parseExtAck(sock: *NetlinkSocket, msg: []const u8, flags: u16) void {
    sock.extack_len = 0;
    if (flags & NLM_F_ACK_TLVS == 0) return;
    if (msg.len < @sizeOf(NlMsgHdr) + 4) return;

    // Skip errno (4 bytes).
    var off: usize = @sizeOf(NlMsgHdr) + 4;
    // Unless the kernel set NLM_F_CAPPED, the original request header follows.
    if (flags & NLM_F_CAPPED == 0) {
        if (off + @sizeOf(NlMsgHdr) > msg.len) return;
        const orig = bytesAsValue(NlMsgHdr, msg[off..]);
        const orig_payload = nlmsgAlign(orig.len);
        if (off + orig_payload > msg.len) {
            off = msg.len;
        } else {
            off += orig_payload;
        }
    }

    if (off >= msg.len) return;
    captureExtAck(sock, msg[off..]);
}

// Copy the NLMSGERR_ATTR_MSG text among `attrs` into the socket.
fn captureExtAck(sock: *NetlinkSocket, attrs: []const u8) void {
    var iter = parseAttrs(attrs);
    while (iter.next()) |attr| {
        if (attr.type_ == NLMSGERR_ATTR_MSG) {
            const text_end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
            const copy_len = @min(text_end, sock.extack_buf.len);
            @memcpy(sock.extack_buf[0..copy_len], attr.data[0..copy_len]);
            sock.extack_len = copy_len;
            return;
        }
    }
}

pub fn parseAttrs(data: []const u8) AttrIterator {
    return .{ .data = data, .offset = 0 };
}

pub const ParsedAttr = struct {
    type_: u16,
    data: []const u8,
};

pub const AttrIterator = struct {
    data: []const u8,
    offset: usize,

    pub fn next(self: *AttrIterator) ?ParsedAttr {
        if (self.offset + @sizeOf(RtAttrHdr) > self.data.len) return null;

        const len = std.mem.readInt(u16, self.data[self.offset..][0..2], native_endian);
        const attr_type = std.mem.readInt(u16, self.data[self.offset + 2 ..][0..2], native_endian);

        if (len < @sizeOf(RtAttrHdr) or self.offset + len > self.data.len) return null;

        const payload = self.data[self.offset + @sizeOf(RtAttrHdr) .. self.offset + len];
        self.offset += rtaAlign(len);

        return .{
            .type_ = attr_type & ~@as(u16, NLA_F_NESTED | NLA_F_NET_BYTEORDER),
            .data = payload,
        };
    }
};

pub fn uint32Attr(val: u32) [4]u8 {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, val, native_endian);
    return buf;
}

pub fn uint16Attr(val: u16) [2]u8 {
    var buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &buf, val, native_endian);
    return buf;
}

pub fn uint16AttrBE(val: u16) [2]u8 {
    var buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &buf, val, .big);
    return buf;
}

pub fn uint32AttrBE(val: u32) [4]u8 {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, val, .big);
    return buf;
}

pub fn uint8Attr(val: u8) [1]u8 {
    return .{val};
}

pub fn readUint32(data: []const u8) u32 {
    return std.mem.readInt(u32, data[0..4], native_endian);
}

pub fn readUint16(data: []const u8) u16 {
    return std.mem.readInt(u16, data[0..2], native_endian);
}

pub fn readInt32(data: []const u8) i32 {
    return @bitCast(readUint32(data));
}

pub fn asBytes(comptime T: type, val: *const T) []const u8 {
    return std.mem.asBytes(val);
}

// One netlink message inside a received datagram.
pub const Message = struct {
    type_: u16,
    flags: u16,
    seq: u32,
    pid: u32,
    // The payload after the netlink header.
    data: []const u8,
};

// Walks the netlink messages of one datagram. Stops at the first message
// whose length does not fit the remaining bytes.
pub const MessageIterator = struct {
    buf: []const u8,
    offset: usize = 0,

    pub fn next(self: *MessageIterator) ?Message {
        const rest = self.buf[self.offset..];
        if (rest.len < @sizeOf(NlMsgHdr)) return null;
        const hdr = bytesAsValue(NlMsgHdr, rest);
        if (hdr.len < @sizeOf(NlMsgHdr) or hdr.len > rest.len) return null;
        self.offset += @min(nlmsgAlign(hdr.len), rest.len);
        return .{
            .type_ = hdr.type_,
            .flags = hdr.flags,
            .seq = hdr.seq,
            .pid = hdr.pid,
            .data = rest[@sizeOf(NlMsgHdr)..hdr.len],
        };
    }
};

pub fn messages(datagram: []const u8) MessageIterator {
    return .{ .buf = datagram };
}

pub fn bytesAsValue(comptime T: type, data: []const u8) T {
    var val: T = undefined;
    @memcpy(std.mem.asBytes(&val), data[0..@sizeOf(T)]);
    return val;
}
