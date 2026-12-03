// Package netlink provides a Zig library for Linux netlink communication.
// Netlink is the interface a user-space program in Linux uses to communicate
// with the kernel. It can be used to add and remove interfaces, set up IP
// addresses and routes, and configure network features. Netlink communication
// requires elevated privileges, so in most cases this code needs to run as root.

pub const nl = @import("nl.zig");
pub const types = @import("types.zig");
pub const link = @import("link.zig");
pub const addr = @import("addr.zig");
pub const route = @import("route.zig");
pub const neigh = @import("neigh.zig");
pub const link_set = @import("link_set.zig");
pub const bridge = @import("bridge.zig");
pub const subscribe = @import("subscribe.zig");
pub const nexthop = @import("nexthop.zig");
pub const rule = @import("rule.zig");
pub const ipset = @import("ipset.zig");
pub const conntrack = @import("conntrack.zig");
pub const qdisc = @import("qdisc.zig");
pub const filter = @import("filter.zig");
pub const genl = @import("genl.zig");
pub const ethtool = @import("ethtool.zig");
pub const fou = @import("fou.zig");
pub const gtp = @import("gtp.zig");
pub const netdev = @import("netdev.zig");
pub const xfrm = @import("xfrm.zig");
pub const devlink = @import("devlink.zig");
pub const rdma = @import("rdma.zig");
pub const sock_diag = @import("sock_diag.zig");
pub const netns = @import("netns.zig");
pub const sockopt = @import("sockopt.zig");
pub const proc_event = @import("proc_event.zig");
pub const bpf = @import("bpf.zig");
pub const vdpa = @import("vdpa.zig");

// Re-export primary types for convenience
pub const Address = nl.Address;
pub const NetlinkSocket = nl.NetlinkSocket;
pub const LinkAttrs = types.LinkAttrs;
pub const LinkType = types.LinkType;
pub const LinkOperState = types.LinkOperState;
pub const Addr = types.Addr;
pub const IPNet = types.IPNet;
pub const Route = types.Route;
pub const Neigh = types.Neigh;
pub const Scope = types.Scope;
pub const RouteProtocol = types.RouteProtocol;
pub const LinkStatistics = types.LinkStatistics;
pub const PeerAttrs = types.PeerAttrs;
pub const LinkXdp = types.LinkXdp;
pub const Rule = rule.Rule;
pub const RulePortRange = rule.RulePortRange;
pub const RuleUidRange = rule.RuleUidRange;
pub const RuleFilterMask = rule.RuleFilterMask;
pub const NetkitMode = types.NetkitMode;
pub const NetkitPolicy = types.NetkitPolicy;
pub const NetkitScrub = types.NetkitScrub;
pub const TuntapMode = types.TuntapMode;
pub const NexthopInfo = types.NexthopInfo;
pub const Nexthop = types.Nexthop;
pub const NexthopGroupMember = types.NexthopGroupMember;
pub const NexthopResilientGroup = types.NexthopResilientGroup;

// Re-export primary functions for convenience

// Link operations
pub const linkAdd = link.linkAdd;
pub const linkAddTuntap = link.linkAddTuntap;
pub const linkDel = link.linkDel;
pub const linkList = link.linkList;
pub const linkByName = link.linkByName;
pub const linkByIndex = link.linkByIndex;
pub const linkSetXdpFd = link.linkSetXdpFd;
pub const linkSetXdpFdWithFlags = link.linkSetXdpFdWithFlags;
pub const linkSetUp = link.linkSetUp;
pub const linkSetDown = link.linkSetDown;
pub const linkSetMTU = link.linkSetMTU;
pub const linkSetName = link.linkSetName;
pub const linkSetMaster = link.linkSetMaster;
pub const linkSetNoMaster = link.linkSetNoMaster;
pub const linkSetARPOff = link.linkSetARPOff;
pub const linkSetARPOn = link.linkSetARPOn;
pub const linkSetPromiscOn = link.linkSetPromiscOn;
pub const linkSetPromiscOff = link.linkSetPromiscOff;
pub const linkSetHardwareAddr = link.linkSetHardwareAddr;

// Address operations
pub const addrAdd = addr.addrAdd;
pub const addrReplace = addr.addrReplace;
pub const addrDel = addr.addrDel;
pub const addrList = addr.addrList;

// Route operations
pub const routeAdd = route.routeAdd;
pub const routeReplace = route.routeReplace;
pub const routeDel = route.routeDel;
pub const routeList = route.routeList;
pub const routeListFiltered = route.routeListFiltered;
pub const routeAppend = route.routeAppend;
pub const routeAddEcmp = route.routeAddEcmp;
pub const routeChange = route.routeChange;
pub const routeGet = route.routeGet;
pub const routeGetWithOptions = route.routeGetWithOptions;
pub const routeListFilteredMask = route.routeListFilteredMask;
pub const routeListFilteredIter = route.routeListFilteredIter;
pub const RouteGetOptions = route.RouteGetOptions;
pub const RouteFilterMask = route.RouteFilterMask;
pub const route_encap = @import("route_encap.zig");
pub const Encap = types.Encap;
pub const MplsStack = types.MplsStack;

// Neighbor operations
pub const neighAdd = neigh.neighAdd;
pub const neighSet = neigh.neighSet;
pub const neighAppend = neigh.neighAppend;
pub const neighDel = neigh.neighDel;
pub const neighList = neigh.neighList;

// Nexthop operations
pub const nexthopAdd = nexthop.nexthopAdd;
pub const nexthopReplace = nexthop.nexthopReplace;
pub const nexthopDel = nexthop.nexthopDel;
pub const nexthopList = nexthop.nexthopList;

// Rule operations
pub const ruleAdd = rule.ruleAdd;
pub const ruleDel = rule.ruleDel;
pub const ruleList = rule.ruleList;
pub const ruleListFiltered = rule.ruleListFiltered;

// ipset operations (on a NETLINK_NETFILTER socket)
pub const ipsetProtocol = ipset.ipsetProtocol;
pub const ipsetCreate = ipset.ipsetCreate;
pub const ipsetDestroy = ipset.ipsetDestroy;
pub const ipsetFlush = ipset.ipsetFlush;
pub const ipsetSwap = ipset.ipsetSwap;
pub const ipsetList = ipset.ipsetList;
pub const ipsetListAll = ipset.ipsetListAll;
pub const ipsetAdd = ipset.ipsetAdd;
pub const ipsetDel = ipset.ipsetDel;
pub const ipsetTest = ipset.ipsetTest;

// Conntrack operations (on a NETLINK_NETFILTER socket)
pub const ConntrackFlow = conntrack.ConntrackFlow;
pub const ConntrackFilter = conntrack.ConntrackFilter;
pub const conntrackTableList = conntrack.conntrackTableList;
pub const conntrackTableListByZone = conntrack.conntrackTableListByZone;
pub const conntrackTableFlush = conntrack.conntrackTableFlush;
pub const conntrackCreate = conntrack.conntrackCreate;
pub const conntrackUpdate = conntrack.conntrackUpdate;
pub const conntrackDelete = conntrack.conntrackDelete;
pub const conntrackDeleteFilters = conntrack.conntrackDeleteFilters;

// Traffic control: qdiscs and classes
pub const Qdisc = qdisc.Qdisc;
pub const Class = qdisc.Class;
pub const qdiscAdd = qdisc.qdiscAdd;
pub const qdiscReplace = qdisc.qdiscReplace;
pub const qdiscChange = qdisc.qdiscChange;
pub const qdiscDel = qdisc.qdiscDel;
pub const qdiscList = qdisc.qdiscList;
pub const classAdd = qdisc.classAdd;
pub const classReplace = qdisc.classReplace;
pub const classChange = qdisc.classChange;
pub const classDel = qdisc.classDel;
pub const classList = qdisc.classList;

// Traffic control: filters, actions and chains
pub const Filter = filter.Filter;
pub const Action = filter.Action;
pub const Chain = filter.Chain;
pub const filterAdd = filter.filterAdd;
pub const filterReplace = filter.filterReplace;
pub const filterDel = filter.filterDel;
pub const filterList = filter.filterList;
pub const chainAdd = filter.chainAdd;
pub const chainDel = filter.chainDel;
pub const chainList = filter.chainList;

// Generic netlink (on a NETLINK_GENERIC socket)
pub const GenlFamily = genl.GenlFamily;
pub const genlFamilyGet = genl.genlFamilyGet;
pub const genlFamilyList = genl.genlFamilyList;

pub const linkModify = link.linkModify;
pub const linkByAlias = link.linkByAlias;
pub const linkVfList = link.linkVfList;
pub const linkTuntapAddQueues = link.linkTuntapAddQueues;

// Operations that change existing links
pub const Protinfo = link_set.Protinfo;
pub const VfSetting = link_set.VfSetting;
pub const linkSetAllmulticastOn = link_set.linkSetAllmulticastOn;
pub const linkSetAllmulticastOff = link_set.linkSetAllmulticastOff;
pub const linkSetMulticastOn = link_set.linkSetMulticastOn;
pub const linkSetMulticastOff = link_set.linkSetMulticastOff;
pub const linkSetTxQLen = link_set.linkSetTxQLen;
pub const linkSetGroup = link_set.linkSetGroup;
pub const linkSetGSOMaxSegs = link_set.linkSetGSOMaxSegs;
pub const linkSetGSOMaxSize = link_set.linkSetGSOMaxSize;
pub const linkSetGROMaxSize = link_set.linkSetGROMaxSize;
pub const linkSetGSOIPv4MaxSize = link_set.linkSetGSOIPv4MaxSize;
pub const linkSetGROIPv4MaxSize = link_set.linkSetGROIPv4MaxSize;
pub const linkSetNsPid = link_set.linkSetNsPid;
pub const linkSetNsFd = link_set.linkSetNsFd;
pub const linkSetAlias = link_set.linkSetAlias;
pub const linkAddAltName = link_set.linkAddAltName;
pub const linkDelAltName = link_set.linkDelAltName;
pub const linkSetIP6AddrGenMode = link_set.linkSetIP6AddrGenMode;
pub const linkSetVf = link_set.linkSetVf;
pub const linkSetVfHardwareAddr = link_set.linkSetVfHardwareAddr;
pub const linkSetVfVlan = link_set.linkSetVfVlan;
pub const linkSetVfVlanQos = link_set.linkSetVfVlanQos;
pub const linkSetVfVlanQosProto = link_set.linkSetVfVlanQosProto;
pub const linkSetVfTxRate = link_set.linkSetVfTxRate;
pub const linkSetVfRate = link_set.linkSetVfRate;
pub const linkSetVfState = link_set.linkSetVfState;
pub const linkSetVfSpoofchk = link_set.linkSetVfSpoofchk;
pub const linkSetVfTrust = link_set.linkSetVfTrust;
pub const linkSetVfNodeGUID = link_set.linkSetVfNodeGUID;
pub const linkSetVfPortGUID = link_set.linkSetVfPortGUID;
pub const linkSetHairpin = link_set.linkSetHairpin;
pub const linkSetGuard = link_set.linkSetGuard;
pub const linkSetFastLeave = link_set.linkSetFastLeave;
pub const linkSetLearning = link_set.linkSetLearning;
pub const linkSetVlanTunnel = link_set.linkSetVlanTunnel;
pub const linkSetRootBlock = link_set.linkSetRootBlock;
pub const linkSetFlood = link_set.linkSetFlood;
pub const linkSetIsolated = link_set.linkSetIsolated;
pub const linkSetBrProxyArp = link_set.linkSetBrProxyArp;
pub const linkSetBrProxyArpWiFi = link_set.linkSetBrProxyArpWiFi;
pub const linkSetBrNeighSuppress = link_set.linkSetBrNeighSuppress;
pub const linkSetBRSlaveGroupFwdMask = link_set.linkSetBRSlaveGroupFwdMask;
pub const linkGetProtinfo = link_set.linkGetProtinfo;
pub const bridgeSetMcastSnoop = link_set.bridgeSetMcastSnoop;
pub const bridgeSetVlanFiltering = link_set.bridgeSetVlanFiltering;
pub const bridgeSetVlanDefaultPVID = link_set.bridgeSetVlanDefaultPVID;
pub const linkSetMacvlanMode = link_set.linkSetMacvlanMode;
pub const macvlanMACAddrAdd = link_set.macvlanMACAddrAdd;
pub const macvlanMACAddrDel = link_set.macvlanMACAddrDel;
pub const macvlanMACAddrFlush = link_set.macvlanMACAddrFlush;
pub const macvlanMACAddrSet = link_set.macvlanMACAddrSet;
pub const linkSetVXLANGroup = link_set.linkSetVXLANGroup;
pub const linkSetVXLANVtepDevIndex = link_set.linkSetVXLANVtepDevIndex;
pub const linkSetBondSlaveQueueId = link_set.linkSetBondSlaveQueueId;
pub const linkSetBondSlave = link_set.linkSetBondSlave;
pub const linkDelBondSlave = link_set.linkDelBondSlave;
pub const linkSetBondSlaveActive = link_set.linkSetBondSlaveActive;

pub const addrListWithOptions = addr.addrListWithOptions;
pub const AddrListOptions = addr.AddrListOptions;
pub const parseAddr = addr.parseAddr;
pub const NeighFilter = neigh.NeighFilter;
pub const neighProxyList = neigh.neighProxyList;
pub const neighListExecute = neigh.neighListExecute;

// Bridge VLANs, VLAN tunnel mappings and the VXLAN VNI filter
pub const bridgeVlanAdd = bridge.bridgeVlanAdd;
pub const bridgeVlanAddRange = bridge.bridgeVlanAddRange;
pub const bridgeVlanDel = bridge.bridgeVlanDel;
pub const bridgeVlanDelRange = bridge.bridgeVlanDelRange;
pub const bridgeVlanAddTunnelInfo = bridge.bridgeVlanAddTunnelInfo;
pub const bridgeVlanAddRangeTunnelInfoRange = bridge.bridgeVlanAddRangeTunnelInfoRange;
pub const bridgeVlanDelTunnelInfo = bridge.bridgeVlanDelTunnelInfo;
pub const bridgeVlanDelRangeTunnelInfoRange = bridge.bridgeVlanDelRangeTunnelInfoRange;
pub const bridgeVlanList = bridge.bridgeVlanList;
pub const bridgeVlanTunnelShow = bridge.bridgeVlanTunnelShow;
pub const bridgeVniAdd = bridge.bridgeVniAdd;
pub const bridgeVniAddRange = bridge.bridgeVniAddRange;
pub const bridgeVniDel = bridge.bridgeVniDel;
pub const bridgeVniDelRange = bridge.bridgeVniDelRange;
pub const bridgeVniList = bridge.bridgeVniList;

// Kernel notifications
pub const Subscription = subscribe.Subscription;
pub const Event = subscribe.Event;

// Utility functions
pub const parseIPNet = types.parseIPNet;
pub const parseIP = types.parseIP;
pub const newIPNet = types.newIPNet;
pub const computeBroadcast = types.computeBroadcast;

test {
    @import("std").testing.refAllDecls(@This());
}
