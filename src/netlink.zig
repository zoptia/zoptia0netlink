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
pub const subscribe = @import("subscribe.zig");
pub const nexthop = @import("nexthop.zig");
pub const rule = @import("rule.zig");
pub const ipset = @import("ipset.zig");
pub const conntrack = @import("conntrack.zig");
pub const qdisc = @import("qdisc.zig");
pub const filter = @import("filter.zig");
pub const genl = @import("genl.zig");
pub const ethtool = @import("ethtool.zig");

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
