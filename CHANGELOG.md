# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `NetlinkRequest.executeDiscard`; `Route.src_net` (IPv6 source-specific routes), `Rule.l3mdev`, `Nexthop.family`, `conntrack.parseExpectMsg`, `filter.buildFilterDelRequest`
- `parseIP` accepts IPv6 addresses with an embedded IPv4 part
- `zig build examples`; `tests_fuzz.zig`, which feeds random messages to every public parser
- Links: creation and decoding of vxlan, bond and bond slaves, bridge options, veth peers, vlan QoS maps, macvlan/macvtap, ipvlan/ipvtap, geneve, ipip/sit/ip6tnl, vti/vti6, erspan, vrf, gtp, xfrm, ipoib, bareudp, hsr and arbitrary kinds; generic attributes (alias, group, queue length, GSO/GRO limits, queue counts, altnames, statistics); `linkModify`, `linkByAlias`, `linkVfList`, `linkTuntapAddQueues`
- `link_set.zig`: the remaining operations on existing links (alias, altnames, group, txqlen, GSO/GRO limits, namespace moves, IPv6 address generation mode, VF settings, bridge port flags and `linkGetProtinfo`, bridge/macvlan/VXLAN setters, bond slaves)
- Routes: `routeGet`, `routeGetWithOptions`, `routeAppend`, `routeChange`, `routeAddEcmp`, `routeListFilteredMask`, `routeListFilteredIter`; metrics with locks, realm, tos, input interface, preference, cache info; MPLS destinations; MPLS, SEG6, SEG6LOCAL, BPF and IP encapsulation on routes and multipath nexthops
- Addresses: peer addresses, lifetimes, flags, metric, `addrListWithOptions` (including another namespace by id), `parseAddr`
- Neighbors: `neighProxyList`, `neighListExecute`, bridge and VXLAN FDB attributes, cache info
- `bridge.zig`: bridge VLANs, VLAN tunnel mappings and the VXLAN VNI filter
- `xfrm.zig`: IPsec states, policies, default policy and monitor
- `sock_diag.zig`: TCP, UDP, UNIX and XDP socket diagnostics and socket destroy
- `devlink.zig`, `rdma.zig`, `vdpa.zig`, `fou.zig`, `gtp.zig`, `netdev.zig`
- `netns.zig`: namespace ids, namespace handles and `openSocketAt`; `sockopt.zig`: socket options; `proc_event.zig`: process events; `bpf.zig`: minimal program loading
- `test-vm.sh` accepts `TESTS`, `EXTRA_MODULES` and `TEST_VM_DIR`
- Kernel notifications: `Subscription` delivers link, address, route and neighbor events (`subscribe.zig`), for example carrier loss when a cable is pulled
- `NetlinkSocket.subscribe`, `addMembership`, `dropMembership`, `waitReadable` and `receiveEvents`; `nl.messages` to walk a received datagram; `RTNLGRP_*` constants
- `LinkAttrs.isUp` and `LinkAttrs.hasCarrier`
- `addr.parseAddrMsg` and `neigh.parseNeighMsg` are public

### Changed

- Operations return the transport's own error (`SendFailed`, `RecvFailed`, `RequestTooLarge`, ...) instead of `NetlinkError` when the request did not reach the kernel or was not answered
- Data that does not fit is refused instead of being cut: link names (`NameTooLong`), address labels (`LabelTooLong`), and filters whose actions or u32 keys could not all be decoded (`ActionList.incomplete`, `U32Sel.incomplete`)
- `linkAdd` applies the generic attributes of TUN/TAP devices, attaches an XDP program, brings up a netkit peer, and deletes the link again when a later step fails; `linkModify` leaves out attributes that are fixed at creation and needs an index or a name
- `BridgeVlanChange.tun_id` is optional, because 0 is a valid tunnel id
- `Scope` accepts user-defined values, so a `switch` on it needs an `else` or `_` prong
- `socketDestroy` closes only the socket with exactly the given endpoints and fails with `NotFound` or `MultipleMatches` otherwise
- Flower matches the kernel would ignore are completed or refused with `InvalidFilter`, as is a police next to actions
- `Netem.limit` defaults to 1000 (0 drops every packet); bucket sizes are converted without rounding to microseconds
- Nexthop weights above 256 are sent instead of clamped
- A source prefix of an IPv6 route is reported in `src_net`, not `src`; an expired route has `expires = 0`
- Link notifications of a single address family, such as a port leaving its bridge, arrive as `Event.other`
- `fouAdd` and `fouDel` refuse a peer port without a peer address, which the kernel ignores
- `Route.eql` compares the fields upstream's `Equal` compares (it compared six before); `Route` grew to about 7 KiB
- `buildRouteRequest` can return `InvalidEncap`; `LinkAddError` and `RouteError` gained `RequestTooLarge`
- An encapsulation on a route is decoded only together with its `RTA_ENCAP_TYPE`
- `parseAddrMsg` returns null for a message without an address; a peer address is reported as a host address with the prefix length on `peer`
- `Neigh.ip` defaults to 0.0.0.0
- veth: `peer.up` is applied after creation, because the kernel rejects a peer created up
- `parseIPNet` rejects a prefix longer than the address
- `last_errno` is reset at the start of every request
- The library no longer refers to `std.posix`; file descriptors are `std.os.linux.fd_t` (the same type, `i32`)

### Fixed

- `socketDestroy` closed the listener on the local port when the connection did not exist
- `ethtoolStats` could overrun its buffer on older kernels when the number of statistics changed
- `linkSetName` cut long names and panicked on names of 15 bytes
- A route with a user-defined scope and an IPv6 group of more than four digits in `parseIP` caused a panic
- A tunnel mapping with id 0 changed or deleted the VLAN itself
- `ruleDel` dropped the suppress settings of a rule without a table and could delete another rule
- Listed objects that could not be sent back: routes through a nexthop object or over a link that is down, source-specific IPv6 routes, l3mdev rules, IPv6 nexthops without a gateway, u32 mirrors, TBF with a peak rate, outgoing ESN states
- `filterDel` failed for filters with bpf actions; `filterList` left out fw filters without class and actions
- Entries of the conntrack expect table were decoded with the wrong attribute numbers
- ipset entry counters were not sent; v4-mapped xfrm selectors were rejected; `xfrmStateAllocSpi` dropped the direction and CPU
- Filtering neighbors by master found nothing; nexthop weights above 256 were misread
- Netem jitter without a delay was sent in the wrong unit
- 32-bit targets: socket timeouts and, on x86, xfrm structure sizes; big-endian: the destination register in `bpf` programs
- Interrupted system calls are retried, a truncated datagram is reported, sequence numbers wrap around, and `lastExtAck` no longer returns the text of an earlier request
- `netns.unshare` left the thread in the new namespace when it failed
- `zig build test` as root could reuse the cached result of an unprivileged run
- A dump that the kernel ends with an error code in `NLMSG_DONE` returned an empty result; it now fails with `NetlinkError`
- An interrupted dump freed its partial results twice
- A link alias given at creation was silently ignored by the kernel; `linkAdd` now applies it with a follow-up request

## [0.3.0] - 2026-12-03

### Added

- `RTN_BLACKHOLE` and `RTN_PROHIBIT` route type constants
- Nexthop objects: `nexthopAdd`, `nexthopReplace`, `nexthopDel`, `nexthopList`, including nexthop groups and resilient nexthop groups (upstream 6909cba)
- Routes: `via` (`RTA_VIA`), `nh_id` (`RTA_NH_ID`) and multipath nexthops (`setMultipath` / `getMultipath`, `RTA_MULTIPATH`)
- `Address.isV4Mapped`, `toV4Mapped` and `unmapV4`; a v4-mapped gateway is sent as a 16-byte nexthop on an IPv6 route (upstream 9537a5a)
- GRE: local/remote, input/output keys and flags, bound device, TTL, TOS, PMTU discovery, encapsulation settings, flow-based mode, `gre_flowinfo` and `gre_tnl_flags`, all encoded and read back; IPv6 endpoints select `ip6gre` / `ip6gretap` (upstream cd8b65c, 681c8ce, c3c433e, 627b3bd, 2cd1a50)
- netkit links with peer settings, including peer queue counts (upstream 1d39b13)
- TUN/TAP creation through `/dev/net/tun` (`linkAddTuntap`, and `linkAdd` for `.tuntap`), and decoding of the kernel's `tun` link data
- `LinkAttrs.setNameChecked`, which fails instead of truncating
- `NetlinkSocket.fromFd` to adopt an existing netlink socket (upstream 574e8ae)
- Policy routing rules: `ruleAdd`, `ruleDel`, `ruleList`, `ruleListFiltered`, with `Rule.eql` and zero-length-prefix filter matching (upstream 9a94425, af2a3ea)
- Traffic control qdiscs and classes: `qdiscAdd/Replace/Change/Del/List`, `classAdd/Replace/Change/Del/List` for pfifo, bfifo, pfifo_fast, prio, tbf, htb, netem, ingress, clsact, fq, fq_codel, sfq, hfsc, including the netem attribute conversions (upstream 1d1c625)
- Traffic control filters, actions and chains: u32, fw, matchall, flower, bpf; gact, mirred, bpf, police, skbedit, tunnel_key, connmark, csum, vlan, pedit, sample (includes upstream 3fdd742, d450941)
- Conntrack over `NETLINK_NETFILTER`: list, list by zone, flush, create, update, delete, delete by filter; zones, status and labels (upstream 5a89637, f16f0db, ccaca5d, d99a981, c05a276)
- ipset over `NETLINK_NETFILTER`: create, destroy, flush, swap, list, add, del, test, with named errors for the kernel's ipset error codes (includes upstream c822ed7, 1c4c566)
- Generic netlink family resolution: `genlFamilyGet`, `genlFamilyList` (includes upstream 9c2aece)
- ethtool: features, rings and RSS over netlink; RX flow steering rules for IPv4 and IPv6; `vethPeerIndex`, `ethtoolStats` (upstream dcee557, cf01b55, 82d416e, 5537980, 519e32c, ea02337, e536899, 4df3b8d)
- XDP: `linkSetXdpFd`, `linkSetXdpFdWithFlags`, and the attached program in `LinkAttrs.xdp`
- `test-vm.sh`: runs the whole suite as root inside a throwaway QEMU virtual machine
- `NetlinkSocket.last_errno`: the errno of the last rejected request
- Request builders and message parsers are public (`buildLinkAddRequest`, `parseLinkMsg`, `buildRouteRequest`, `parseRouteMsg`, ...)

### Changed

- Minimum Zig version: 0.17.0 (was 0.16.0)
- Array multiplication (`**`) replaced with `@splat`; `@intFromEnum`/`@enumFromInt` replaced with `@backingInt`/`@fromBackingInt`
- Examples print addresses with `{f}` instead of the removed `std.io.getStdErr()`
- Route requests whose destination, source and gateway are not of one address family now fail with `FamilyMismatch` before reaching the kernel
- GRE links always send flags, PMTU discovery, TTL, TOS and encapsulation attributes, as upstream does; `gre_pmtudisc` defaults to off
- `LinkAddError` gained `InvalidArgument`, `NameTooLong`, `TunOpenFailed`, `TunIoctlFailed` and `LinkNotFound`; `LinkError` is now the same set
- Routes in tables above 255 set the header table field to `RT_TABLE_UNSPEC` (the id still travels in `RTA_TABLE`), as upstream does
- `nl.zeroTerminated` is removed; it returned its argument unchanged
- The kernel kinds `tun`, `ip6gre` and `ip6gretap` decode as `.tuntap`, `.gretun` and `.gretap` instead of `.generic`

### Fixed

- Netlink message headers are copied out of the receive buffer instead of being read through an unaligned pointer, which panicked with "incorrect alignment" in safe builds
- A response header with a length below the header size returns `InvalidMessage` instead of looping forever
- `RTA_DST` is no longer sent for unreachable/blackhole/prohibit routes with a zero-length destination (upstream vishvananda/netlink d9154c8)
- A request that outgrows the 4096-byte request buffer fails with `RequestTooLarge`; before, an oversized attribute was silently dropped and oversized raw data wrote out of bounds
- `IPNet.contains` no longer indexes out of bounds for a prefix longer than the address
- TUN/TAP names of 16 bytes or more are rejected with `NameTooLong` instead of being truncated (upstream bfaa90b)

## [0.2.0] - 2026-05-26

### Added

- Transparent retry on `NLM_F_DUMP_INTR` (up to 10 attempts; opt-out via `NetlinkSocket.retry_dump_interrupted`)
- Kernel-side `NETLINK_EXT_ACK` reporting; readable extack message via `sock.lastExtAck()`
- `NETLINK_GET_STRICT_CHK` enabled so kernel honors per-request filters
- `addrList` passes ifindex in `RTM_GETADDR` for kernel-side filtering
- VLAN-specific data on link create: `vlan_id`, `vlan_proto`, `vlan_flags`, `vlan_flags_mask` (`IFLA_VLAN_*`)
- gretap/gretun: `gre_ignore_df` (`IFLA_GRE_IGNORE_DF`)
- VXLAN: `vxlan_id`, `vxlan_vni_filter` (`IFLA_VXLAN_VNIFILTER`)
- Generic `IFLA_HEADROOM` / `IFLA_TAILROOM` parsing
- Route `expires` field (`RTA_EXPIRES`)
- IPv6 LWT tunnel encap on routes (`Ip6tnlEncap` with network-byte-order ID and FLAGS)

### Changed

- Minimum Zig version: 0.16.0 (was 0.14.0)
- Replaced `std.posix.socket`/`bind`/`close` with direct `linux.*` syscalls and `linux.errno` checks
- `std.ArrayList` initialized as `.empty` per Zig 0.16 API

## [0.1.0] - 2026-03-20

### Added

- Core netlink socket communication layer (`NetlinkSocket`, `NetlinkRequest`, `RtAttr`)
- Link operations: `linkAdd`, `linkDel`, `linkList`, `linkByName`, `linkByIndex`, `linkSetUp`, `linkSetDown`, `linkSetMTU`, `linkSetName`, `linkSetMaster`, `linkSetNoMaster`, `linkSetARPOff`, `linkSetARPOn`, `linkSetPromiscOn`, `linkSetPromiscOff`, `linkSetHardwareAddr`
- Address operations: `addrAdd`, `addrReplace`, `addrDel`, `addrList`
- Route operations: `routeAdd`, `routeReplace`, `routeDel`, `routeList`, `routeListFiltered`
- Neighbor operations: `neighAdd`, `neighSet`, `neighAppend`, `neighDel`, `neighList`
- Utility functions: `parseIPNet`, `parseIP`, `newIPNet`, `computeBroadcast`
- Support for 21 link types: device, dummy, ifb, bridge, vlan, veth, macvlan, macvtap, tuntap, vxlan, ipvlan, bond, geneve, gretap, gretun, iptun, ip6tnl, sit, vti, vrf, wireguard
- 97 test cases (unit and integration)
- Test runner script (`test.sh`)

[0.3.0]: https://github.com/zoptia/zoptia0netlink/releases/tag/v0.3.0
[0.2.0]: https://github.com/zoptia/zoptia0netlink/releases/tag/v0.2.0
[0.1.0]: https://github.com/zoptia/zoptia0netlink/releases/tag/v0.1.0
