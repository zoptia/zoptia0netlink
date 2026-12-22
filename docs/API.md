# zoptia0netlink API Reference

zoptia0netlink is a Zig library for Linux netlink communication. It provides a
typed interface for managing network interfaces, IP addresses, routes, and
neighbor (ARP/NDP) entries. Changing the configuration requires
`CAP_NET_ADMIN`; most list operations do not.

Unless noted otherwise, operations fail with `NetlinkError` when the kernel
rejects the request -- `last_errno` and `lastExtAck()` of the socket then hold
the reason -- and with the transport's own error (`SendFailed`, `RecvFailed`,
`RequestTooLarge`, ...) when the request could not be sent or answered.

---

## Table of Contents

- [NetlinkSocket](#netlinksocket)
- [Link Operations](#link-operations)
- [Address Operations](#address-operations)
- [Route Operations](#route-operations)
- [Nexthop Operations](#nexthop-operations)
- [Neighbor Operations](#neighbor-operations)
- [Other Modules](#other-modules)
- [Types](#types)
- [Enums](#enums)
- [Utility Functions](#utility-functions)
- [Constants](#constants)

---

## NetlinkSocket

Defined in `src/nl.zig`. Wraps a raw netlink socket file descriptor and tracks
the kernel-assigned port ID and sequence counter.

### Fields

| Field | Type              | Description                          |
|-------|-------------------|--------------------------------------|
| `fd`  | `linux.fd_t`      | File descriptor for the netlink socket |
| `sa`  | `linux.sockaddr.nl` | Bound socket address (contains `pid`) |
| `seq` | `u32`             | Monotonically increasing sequence number |

### `open`

```zig
pub fn open(protocol: u32) !NetlinkSocket
```

Opens a netlink socket, binds it, and reads back the kernel-assigned port ID.

- **protocol** -- Netlink protocol family. Use `NETLINK_ROUTE` (0) for all
  link/addr/route/neigh operations.
- **Returns** -- A ready-to-use `NetlinkSocket`.
- **Errors** -- `SocketOpenFailed`, `BindFailed`, `GetSockNameFailed`.

### `fromFd`

```zig
pub fn fromFd(fd: linux.fd_t) !NetlinkSocket
```

Wraps an already-open, already-bound `AF_NETLINK` socket -- for example one
opened in another network namespace or handed over by a supervisor -- and reads
its port ID back from the kernel. Extended ACKs and strict checking are enabled
as in `open`.

- **Ownership** -- The caller keeps the descriptor if the call fails. After a
  successful call, `close` closes it.
- **Errors** -- `GetSockNameFailed` if `fd` is not a socket,
  `NotNetlinkSocket` if it is a socket of another family.

### `close`

```zig
pub fn close(self: *NetlinkSocket) void
```

Closes the underlying file descriptor and sets `fd` to -1.

### `send`

```zig
pub fn send(self: *NetlinkSocket, data: []const u8) !void
```

Sends a raw netlink message to the kernel (destination pid = 0).

- **Errors** -- `SendFailed`.

### `receive`

```zig
pub fn receive(self: *NetlinkSocket, buf: []u8) !struct { len: usize, pid: u32 }
```

Receives a netlink message into `buf`.

- **Returns** -- Number of bytes received and the sender's port ID.
- **Errors** -- `ShortRead` if fewer than `@sizeOf(NlMsgHdr)` bytes arrived,
  `MessageTruncated` if the datagram did not fit `buf` (it is lost),
  `RecvFailed` otherwise.

### `getNextSeq`

```zig
pub fn getNextSeq(self: *NetlinkSocket) u32
```

Advances and returns the sequence number, which wraps around and is never 0. Used internally by
`NetlinkRequest.execute` to match requests with responses.

---

## Link Operations

All link functions are defined in `src/link.zig` and re-exported from the
root `netlink` module.

### `linkAdd`

```zig
pub fn linkAdd(sock: *NetlinkSocket, attrs: *const LinkAttrs) LinkAddError!void
```

Creates a new network interface.

- **attrs** -- Populate `name` (via `setName`), `link_type`, and optionally
  `mtu`, `tx_qlen`, `num_tx_queues`, `num_rx_queues`, `hardware_addr`, `group`.
  Type-specific fields (`vlan_*`, `vxlan_*`, `gre_*`, `netkit_*`, `peer`) apply
  to the matching `link_type`.
- **GRE** -- For `.gretap` / `.gretun`, an IPv6 `gre_local` or `gre_remote`
  selects the `ip6gretap` / `ip6gre` kernel kinds. A non-zero `gre_ikey` or
  `gre_okey` sets the key flag for that direction. Path MTU discovery, TTL, TOS
  and the encapsulation settings are always sent, so `gre_pmtudisc` defaults to
  off (the kernel default without the attribute is on). `gre_ignore_df` is sent
  only when non-null, and the kernel accepts `true` only with `gre_pmtudisc`
  off. `gre_flow_based` sends collect-metadata and nothing else.
- **netkit** -- For `.netkit`, `peer` configures the second device of the pair
  (name, MTU, queue counts, MAC, up state). A hardware address on either device
  is only allowed with `netkit_mode = .l2`; otherwise `InvalidArgument`.
- **TUN/TAP** -- `.tuntap` devices are created through `linkAddTuntap` and the
  queue descriptors are closed afterwards, so `tuntap_non_persist` is rejected
  here. `mtu` and `master_index` are applied after creation.
- **Equivalent** -- `ip link add <name> type <type>`
- **Errors** -- `LinkAddError` (includes `NetlinkError`, `SendFailed`,
  `ShortRead`, `WrongSenderPid`, `InvalidMessage`, `OutOfMemory`,
  `SocketError`, `GetSockNameFailed`, `Unexpected`, and the link-specific
  errors listed in `link.zig`).

### `linkAddTuntap`

```zig
pub fn linkAddTuntap(attrs: *LinkAttrs, fds_out: ?[]linux.fd_t) LinkAddError!void
```

Creates a TUN/TAP device through `/dev/net/tun`. No netlink socket is involved.

- **attrs** -- `name` (may be empty or a template such as `"tap%d"`),
  `tuntap_mode` (`.tun` or `.tap`), `tuntap_flags` (0 selects the single-queue
  or multi-queue defaults), `tuntap_queues` (0 means one queue),
  `tuntap_owner`, `tuntap_group`, `tuntap_non_persist`. On success `attrs`
  holds the name the kernel assigned.
- **fds_out** -- When given, receives one descriptor per queue; they belong to
  the caller and the slice must hold at least `tuntap_queues` entries. When
  null, the descriptors are closed and at most 8 queues are supported.
- **Equivalent** -- `ip tuntap add <name> mode <tun|tap>`
- **Errors** -- `NameTooLong` for a name of 16 bytes or more (the device is not
  created), `InvalidArgument` for a non-persistent device without `fds_out` or
  a too-small `fds_out`, `TunOpenFailed`, `TunIoctlFailed`.

### `linkDel`

```zig
pub fn linkDel(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Deletes a network interface by its index.

- **Equivalent** -- `ip link del <name>`
- **Errors** -- `LinkAddError`.

### `linkList`

```zig
pub fn linkList(sock: *NetlinkSocket, allocator: std.mem.Allocator) ![]LinkAttrs
```

Returns all network interfaces as a caller-owned slice of `LinkAttrs`. The
caller must free the returned slice with the same allocator.

- **Equivalent** -- `ip link show`

### `linkByName`

```zig
pub fn linkByName(sock: *NetlinkSocket, name: []const u8) LinkError!LinkAttrs
```

Finds a single interface by its name or one of its alternative names.

- **Equivalent** -- `ip link show <name>`
- **Errors** -- `LinkError` (`LinkAddError` plus `LinkNotFound`).

### `linkByIndex`

```zig
pub fn linkByIndex(sock: *NetlinkSocket, index: i32) LinkError!LinkAttrs
```

Finds a single interface by its ifindex.

- **Errors** -- `LinkError`.

### `linkSetUp`

```zig
pub fn linkSetUp(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Brings an interface up (sets the `IFF_UP` flag).

- **Equivalent** -- `ip link set <name> up`

### `linkSetDown`

```zig
pub fn linkSetDown(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Brings an interface down (clears the `IFF_UP` flag).

- **Equivalent** -- `ip link set <name> down`

### `linkSetMTU`

```zig
pub fn linkSetMTU(sock: *NetlinkSocket, index: i32, mtu: u32) LinkAddError!void
```

Sets the MTU of an interface.

- **Equivalent** -- `ip link set <name> mtu <mtu>`

### `linkSetName`

```zig
pub fn linkSetName(sock: *NetlinkSocket, index: i32, name: []const u8) LinkAddError!void
```

Renames an interface. The interface must be down. A name of more than 15
bytes fails with `NameTooLong`, an empty one with `InvalidArgument`.

- **Equivalent** -- `ip link set <name> name <newname>`

### `linkSetMaster`

```zig
pub fn linkSetMaster(sock: *NetlinkSocket, index: i32, master_index: i32) LinkAddError!void
```

Assigns a master device (e.g., adds a port to a bridge).

- **Equivalent** -- `ip link set <name> master <master>`

### `linkSetNoMaster`

```zig
pub fn linkSetNoMaster(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Removes the master device assignment. Calls `linkSetMaster` with
`master_index = 0`.

- **Equivalent** -- `ip link set <name> nomaster`

### `linkSetARPOff`

```zig
pub fn linkSetARPOff(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Disables ARP on an interface (sets `IFF_NOARP`).

- **Equivalent** -- `ip link set <name> arp off`

### `linkSetARPOn`

```zig
pub fn linkSetARPOn(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Enables ARP on an interface (clears `IFF_NOARP`).

- **Equivalent** -- `ip link set <name> arp on`

### `linkSetPromiscOn`

```zig
pub fn linkSetPromiscOn(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Enables promiscuous mode (sets `IFF_PROMISC`).

- **Equivalent** -- `ip link set <name> promisc on`

### `linkSetPromiscOff`

```zig
pub fn linkSetPromiscOff(sock: *NetlinkSocket, index: i32) LinkAddError!void
```

Disables promiscuous mode (clears `IFF_PROMISC`).

- **Equivalent** -- `ip link set <name> promisc off`

### `linkSetHardwareAddr`

```zig
pub fn linkSetHardwareAddr(sock: *NetlinkSocket, index: i32, hw_addr: [6]u8) LinkAddError!void
```

Sets the hardware (MAC) address of an interface. The interface should be down.

- **Equivalent** -- `ip link set <name> address <mac>`

---

## Address Operations

All address functions are defined in `src/addr.zig` and re-exported from the
root module.

### `addrAdd`

```zig
pub fn addrAdd(sock: *NetlinkSocket, link_index: i32, addr: *const Addr) AddrError!void
```

Adds an IP address to an interface. Fails if the address already exists.

- **Equivalent** -- `ip addr add <addr>/<prefix> dev <name>`
- **Errors** -- `AddrError`.

### `addrReplace`

```zig
pub fn addrReplace(sock: *NetlinkSocket, link_index: i32, addr: *const Addr) AddrError!void
```

Adds or replaces an IP address on an interface.

- **Equivalent** -- `ip addr replace <addr>/<prefix> dev <name>`
- **Errors** -- `AddrError`.

### `addrDel`

```zig
pub fn addrDel(sock: *NetlinkSocket, link_index: i32, addr: *const Addr) AddrError!void
```

Removes an IP address from an interface.

- **Equivalent** -- `ip addr del <addr>/<prefix> dev <name>`
- **Errors** -- `AddrError`.

### `addrList`

```zig
pub fn addrList(
    sock: *NetlinkSocket,
    link_index: i32,
    family: u8,
    allocator: std.mem.Allocator,
) ![]Addr
```

Lists IP addresses. Pass `link_index = 0` to list addresses on all
interfaces. Use `FAMILY_ALL`, `FAMILY_V4`, or `FAMILY_V6` for the family
filter.

- **Equivalent** -- `ip addr show [dev <name>]`

---

## Route Operations

All route functions are defined in `src/route.zig` and re-exported from the
root module.

### `routeAdd`

```zig
pub fn routeAdd(sock: *NetlinkSocket, route: *const Route) RouteError!void
```

Adds a new route. Fails if the route already exists.

- **Equivalent** -- `ip route add <dst> via <gw> dev <name>`
- **Errors** -- `RouteError`.

### `routeReplace`

```zig
pub fn routeReplace(sock: *NetlinkSocket, route: *const Route) RouteError!void
```

Adds or replaces a route.

- **Equivalent** -- `ip route replace <dst> via <gw> dev <name>`
- **Errors** -- `RouteError`.

### `routeDel`

```zig
pub fn routeDel(sock: *NetlinkSocket, route: *const Route) RouteError!void
```

Deletes a route.

- **Equivalent** -- `ip route del <dst>`
- **Errors** -- `RouteError`.

### `routeList`

```zig
pub fn routeList(sock: *NetlinkSocket, family: u8, allocator: std.mem.Allocator) ![]Route
```

Lists all routes for the given address family.

- **Equivalent** -- `ip route show`

### `routeListFiltered`

```zig
pub fn routeListFiltered(
    sock: *NetlinkSocket,
    family: u8,
    link_index: i32,
    allocator: std.mem.Allocator,
) ![]Route
```

Lists routes filtered by output interface index. Pass `link_index = 0` for
all routes (same as `routeList`).

- **Equivalent** -- `ip route show dev <name>`

### Address families, `via` and multipath

`routeAdd`, `routeReplace` and `routeDel` return `FamilyMismatch` when `dst`,
`src`, `gw` or a multipath gateway is not of the route's family. The family is
`Route.family` if set, otherwise that of `dst`, then `gw`, then the first
multipath gateway, then `src`.

- A gateway of the other family goes in `via` (`RTA_VIA`), for example an IPv4
  route through an IPv6 nexthop.
- A v4-mapped gateway (`::ffff:a.b.c.d`, see `Address.toV4Mapped`) is an IPv6
  address and is sent as a 16-byte nexthop on an IPv6 route. For a
  gateway-only route, set `family = FAMILY_V6`. A 4-byte IPv4 gateway on an
  IPv6 route is a `FamilyMismatch`.
- `setMultipath` attaches up to 16 nexthops (`RTA_MULTIPATH`), each with its
  own `link_index`, `hops` (weight minus one), `flags`, `gw` and `via`. Listed
  routes with more nexthops are truncated to 16.
- `nh_id` routes through a nexthop object or group created with `nexthopAdd`.

---

## Nexthop Operations

Nexthop objects (`ip nexthop`) are shared forwarding targets that routes refer
to by id through `Route.nh_id`.

### `nexthopAdd`

```zig
pub fn nexthopAdd(sock: *NetlinkSocket, nh: *const Nexthop) NexthopError!void
```

Adds a nexthop object. An `id` of 0 lets the kernel allocate one. Set either
`blackhole`, or `oif` with an optional `gateway`, or group members via
`setGroup`.

- **Groups** -- A group lists existing nexthop ids with weights 1-256 (0 is
  treated as 1, larger values as 256). `group_type = NEXTHOP_GRP_TYPE_RES`
  with `resilient` settings creates a resilient group; timers are in seconds.
- **Equivalent** -- `ip nexthop add id <id> ...`
- **Errors** -- `InvalidNexthop` for `resilient` without the resilient group
  type, or a non-default group type without members; `NetlinkError` if the
  kernel rejects the request (for example an id that already exists).

### `nexthopReplace`

```zig
pub fn nexthopReplace(sock: *NetlinkSocket, nh: *const Nexthop) NexthopError!void
```

Adds the nexthop or replaces the one with the same id.

- **Equivalent** -- `ip nexthop replace id <id> ...`

### `nexthopDel`

```zig
pub fn nexthopDel(sock: *NetlinkSocket, nh: *const Nexthop) NexthopError!void
```

Deletes the nexthop with `nh.id`; the other fields are ignored.

- **Equivalent** -- `ip nexthop del id <id>`

### `nexthopList`

```zig
pub fn nexthopList(sock: *NetlinkSocket, allocator: std.mem.Allocator) ![]Nexthop
```

Lists all nexthop objects, groups included. The caller frees the slice.
Groups with more than 32 members are truncated to 32.

- **Equivalent** -- `ip nexthop show`

---

## Other Modules

These modules are reached through their namespace on the root module (for
example `netlink.qdisc`); the main operations are also re-exported at the top
level. Each source file documents its functions, types and constants in
place, and exposes its request builders and message parsers for testing.

| Module | Socket protocol | Operations |
|--------|-----------------|------------|
| `rule` | `NETLINK_ROUTE` | `ruleAdd`, `ruleDel`, `ruleList`, `ruleListFiltered` |
| `qdisc` | `NETLINK_ROUTE` | `qdiscAdd/Replace/Change/Del/List`, `classAdd/Replace/Change/Del/List`, handle and clock helpers |
| `filter` | `NETLINK_ROUTE` | `filterAdd/Replace/Del/List`, `chainAdd/Del/List` |
| `conntrack` | `NETLINK_NETFILTER` | `conntrackTableList`, `conntrackTableListByZone`, `conntrackTableFlush`, `conntrackCreate/Update/Delete`, `conntrackDeleteFilters` |
| `ipset` | `NETLINK_NETFILTER` | `ipsetProtocol`, `ipsetCreate/Destroy/Flush/Swap`, `ipsetList`, `ipsetListAll`, `ipsetAdd/Del/Test` |
| `genl` | `NETLINK_GENERIC` | `genlFamilyGet`, `genlFamilyList` |
| `ethtool` | `NETLINK_GENERIC` and ioctl | features, rings and RSS get/set; RX flow rule insert/delete/list/get; `vethPeerIndex`, `ethtoolStats` |
| `fou` | `NETLINK_GENERIC` | `fouAdd`, `fouDel`, `fouList` |
| `gtp` | `NETLINK_GENERIC` | `gtpPdpAdd`, `gtpPdpDel`, `gtpPdpList`, `gtpPdpByTid`, `gtpPdpByItei`, `gtpPdpByMsAddress` |
| `netdev` | `NETLINK_GENERIC` | `netDevQueueGet`, `netDevQueueCreate` |
| `devlink` | `NETLINK_GENERIC` | devices, eswitch get/set, ports (list, get, add, del, function set, split), info, resources, params get/set |
| `vdpa` | `NETLINK_GENERIC` | management devices, device add/del/get/list, config, vendor statistics |
| `link_set` | `NETLINK_ROUTE` and ioctl | `linkSetAlias`, `linkSetGroup`, `linkSetTxQLen`, GSO/GRO limits, `linkSetNsFd`/`linkSetNsPid`, `linkAddAltName`, `linkSetVf*`, bridge port flags and `linkGetProtinfo`, macvlan and VXLAN setters, bond slaves |
| `bridge` | `NETLINK_ROUTE` | `bridgeVlanAdd/Del/List` (and ranges), VLAN tunnel mappings, `bridgeVniAdd/Del/List` |
| `route_encap` | -- | encap types used by `Route.encap`: MPLS, SEG6, SEG6LOCAL, BPF, IP |
| `xfrm` | `NETLINK_XFRM` | `xfrmStateAdd/Update/Del/Get/List/Flush/AllocSpi`, `xfrmPolicyAdd/Update/Del/Get/List/Flush`, default policy, `XfrmMonitor` |
| `sock_diag` | `NETLINK_SOCK_DIAG` (4) | `socketGet`, `socketDestroy`, `socketDiagTCP(Info)`, `socketDiagUDP(Info)`, `unixSocketDiag(Info)`, `socketDiagXDP` |
| `rdma` | `NETLINK_RDMA` (20) | link list/get/add/del/rename, namespace mode, move to a namespace, resources, port statistics |
| `proc_event` | `NETLINK_CONNECTOR` | `Subscription` for process events |
| `netns` | `NETLINK_ROUTE`, syscalls | `getNetNsId*`, `setNetNsId*`, `openCurrent/ByPid/ByName/ByPath`, `create`, `enter`, `Switch`, `openSocketAt` |
| `sockopt` | any | timeouts, receive buffer size, strict check, ext ack, `NETLINK_LISTEN_ALL_NSID` |
| `bpf` | `bpf(2)` | `loadSimpleBpf`, `progLoad` |

Additions to the core modules, documented in their source files:

- `link`: `linkModify`, `linkByAlias`, `linkVfList`, `linkTuntapAddQueues`, and
  the attributes of every link kind listed in the README. An optional field
  left `null` is not sent, so the kernel default applies.
- `route`: `routeGet`, `routeGetWithOptions`, `routeAppend`, `routeChange`,
  `routeAddEcmp`, `routeListFilteredMask`, `routeListFilteredIter`; metrics and
  `Route.encap`. A `Route` is about 7 KiB because each of its 16 inline
  nexthops can carry an encap; prefer `routeListFilteredIter` for large tables.
- `addr`: `addrListWithOptions`, `parseAddr`; `neigh`: `neighProxyList`,
  `neighListExecute` with `NeighFilter`.

Notes that apply across them:

- Open one socket per protocol: `NetlinkSocket.open(nl.NETLINK_NETFILTER)` for
  conntrack and ipset, `NetlinkSocket.open(nl.NETLINK_GENERIC)` for genl and
  ethtool. ethtool's netlink calls also take the family id from
  `ethtool.ethtoolFamilyId(sock)`.
- A request that does not fit the 4096-byte request buffer fails with
  `RequestTooLarge` and is not sent. This limits, for example, an RSS
  indirection table to about a thousand entries per request.
- After a rejected request, `sock.last_errno` holds the kernel's errno and
  `sock.lastExtAck()` its message, if it sent one.
- Results that can be large own allocator memory and have a `deinit`
  (`ipset.IPSetResult`, `ethtool.NetDevFeatures`, `ethtool.NetDevRss`); the
  rest are plain values in an allocator-owned slice.
- Inline capacities: 8 actions per filter, 32 u32 keys per selector, 16
  multipath nexthops per route, 32 members per nexthop group. Building beyond
  a limit is an error; listed objects beyond it are truncated.
- Rule tunnel ids are sent as the 8-byte big-endian value and the IP protocol
  as one byte, which is what the kernel validates; upstream sends 4 bytes for
  each.

### Kernel notifications

```zig
var sub = try netlink.Subscription.open(.{ .link = true, .addr_v4 = true });
defer sub.close();

while (true) {
    const event = sub.next() catch |err| switch (err) {
        // Events were lost: rebuild cached state from linkList/addrList.
        error.Overrun => continue,
        else => return err,
    };
    switch (event) {
        .link => |l| {
            if (l.deleted) continue;
            // Cable plugged in or pulled: isUp() stays true, hasCarrier() flips.
            std.debug.print("{s}: carrier={}\n", .{ l.attrs.getName(), l.attrs.hasCarrier() });
        },
        .addr => |a| std.debug.print("{f}/{d} {s}\n", .{ a.addr.ip, a.addr.prefix_len, if (a.deleted) "removed" else "added" }),
        else => {},
    }
}
```

- `Subscription.open(groups)` takes `link`, `addr_v4`, `addr_v6`, `route_v4`,
  `route_v6`, `neigh`, and `extra` for further `nl.RTNLGRP_*` groups. It needs
  no privileges.
- `next()` blocks; `nextTimeout(ms)` returns null after `ms` milliseconds
  (0 only drains what is queued); `fd()` is the socket for your own
  poll/epoll loop.
- Events are `link`, `addr`, `route`, `neigh` (each with `deleted`), and
  `other` for message types that are not decoded.
- A `Subscription` is about 32 KiB and must stay where it is while in use.
  Use it only for notifications and a separate `NetlinkSocket` for requests.
- A notification reports a change, not the full state. A subscriber that
  starts late should list the current state once after opening.
- Lower level: `NetlinkSocket.subscribe(protocol, groups)`,
  `receiveEvents(buf)` and `nl.messages(datagram)` work for any netlink
  protocol; `subscribe.parseEvent(type, data)` decodes one rtnetlink message.

### XDP

```zig
pub fn linkSetXdpFd(sock: *NetlinkSocket, index: i32, fd: i32) LinkAddError!void
pub fn linkSetXdpFdWithFlags(sock: *NetlinkSocket, index: i32, fd: i32, flags: u32) LinkAddError!void
```

Attaches the XDP program behind `fd` to a link; `fd = -1` detaches. `flags`
takes `XDP_FLAGS_*`. Listed links report the attached program in
`LinkAttrs.xdp`.

---

## Neighbor Operations

All neighbor functions are defined in `src/neigh.zig` and re-exported from the
root module.

### `neighAdd`

```zig
pub fn neighAdd(sock: *NetlinkSocket, neigh: *const Neigh) NeighError!void
```

Adds a new ARP/NDP neighbor entry. Fails if the entry already exists.

- **Equivalent** -- `ip neigh add <ip> lladdr <mac> dev <name>`
- **Errors** -- `NeighError`.

### `neighSet`

```zig
pub fn neighSet(sock: *NetlinkSocket, neigh: *const Neigh) NeighError!void
```

Adds or replaces a neighbor entry.

- **Equivalent** -- `ip neigh replace <ip> lladdr <mac> dev <name>`
- **Errors** -- `NeighError`.

### `neighAppend`

```zig
pub fn neighAppend(sock: *NetlinkSocket, neigh: *const Neigh) NeighError!void
```

Appends an entry to the forwarding database (FDB). Used for bridge FDB
programming.

- **Equivalent** -- `bridge fdb append <mac> dev <name>`
- **Errors** -- `NeighError`.

### `neighDel`

```zig
pub fn neighDel(sock: *NetlinkSocket, neigh: *const Neigh) NeighError!void
```

Deletes a neighbor entry.

- **Equivalent** -- `ip neigh del <ip> dev <name>`
- **Errors** -- `NeighError`.

### `neighList`

```zig
pub fn neighList(
    sock: *NetlinkSocket,
    link_index: i32,
    family: u8,
    allocator: std.mem.Allocator,
) ![]Neigh
```

Lists neighbor entries. Pass `link_index = 0` for all interfaces. Use
`FAMILY_ALL` / `FAMILY_V4` / `FAMILY_V6` for family filtering.

- **Equivalent** -- `ip neigh show [dev <name>]`

---

## Types

### `LinkAttrs`

Defined in `src/types.zig`. Represents the attributes of a network interface.

| Field            | Type                | Default        | Description |
|------------------|---------------------|----------------|-------------|
| `index`          | `i32`               | `0`            | Kernel-assigned interface index (ifindex) |
| `mtu`            | `u32`               | `0`            | Maximum transmission unit in bytes |
| `tx_qlen`        | `i32`               | `-1`           | Transmit queue length; -1 means not set |
| `name`           | `[16]u8`            | all zeros      | Interface name as a fixed buffer (use `getName`/`setName`) |
| `name_len`       | `u8`                | `0`            | Actual length of the name |
| `hardware_addr`  | `?[6]u8`            | `null`         | MAC address (6 bytes), null if not set |
| `flags`          | `u32`               | `0`            | Interface flags (IFF_UP, IFF_NOARP, etc.) |
| `raw_flags`      | `u32`               | `0`            | Unmasked flags as returned by kernel |
| `parent_index`   | `i32`               | `0`            | ifindex of the parent link (IFLA_LINK) |
| `master_index`   | `i32`               | `0`            | ifindex of the master device (e.g., bridge) |
| `oper_state`     | `LinkOperState`     | `.unknown`     | RFC 2863 operational state |
| `statistics`     | `?LinkStatistics`   | `null`         | 64-bit interface statistics (IFLA_STATS64) |
| `group`          | `u32`               | `0`            | Interface group |
| `num_tx_queues`  | `u32`               | `0`            | Number of transmit queues |
| `num_rx_queues`  | `u32`               | `0`            | Number of receive queues |
| `gso_max_segs`   | `u32`               | `0`            | GSO maximum segments |
| `gso_max_size`   | `u32`               | `0`            | GSO maximum size |
| `gro_max_size`   | `u32`               | `0`            | GRO maximum size |
| `net_ns_id`      | `i32`               | `-1`           | Network namespace ID |
| `promisc`        | `u32`               | `0`            | Promiscuity counter |
| `allmulti`        | `u32`               | `0`            | All-multicast counter |
| `alias`          | `[256]u8`           | all zeros      | Interface alias (IFLA_IFALIAS) |
| `alias_len`      | `u8`                | `0`            | Actual length of alias |
| `link_type`      | `LinkType`          | `.device`      | Type of link (bridge, veth, dummy, etc.) |
| `encap_type`     | `[32]u8`            | all zeros      | Encapsulation type string |
| `encap_type_len` | `u8`                | `0`            | Actual length of encap_type |

**Methods:**

- `getName(self: *const LinkAttrs) []const u8` -- Returns the interface name as a slice.
- `setName(self: *LinkAttrs, name: []const u8) void` -- Copies the name into the fixed buffer. A name of more than 15 bytes is cut and sets `name_truncated`; requests then fail with `NameTooLong`.
- `getAlias(self: *const LinkAttrs) []const u8` -- Returns the alias as a slice.

### `LinkStatistics` (`LinkStatistics64`)

A 23-field `extern struct` that mirrors the kernel `rtnl_link_stats64`. All
fields are `u64` with default `0`. Key fields:

`rx_packets`, `tx_packets`, `rx_bytes`, `tx_bytes`, `rx_errors`, `tx_errors`,
`rx_dropped`, `tx_dropped`, `multicast`, `collisions`, plus detailed error
counters (`rx_length_errors`, `rx_crc_errors`, `tx_carrier_errors`, etc.).

### `Addr`

Represents an IP address assigned to an interface.

| Field          | Type            | Default    | Description |
|----------------|-----------------|------------|-------------|
| `ip`           | `Address`       | (required) | The IP address |
| `prefix_len`   | `u8`            | (required) | CIDR prefix length |
| `label`        | `[16]u8`        | all zeros  | Address label (IPv4 only, e.g., "eth0:1") |
| `label_len`    | `u8`            | `0`        | Actual label length |
| `flags`        | `u32`           | `0`        | Address flags (IFA_F_SECONDARY, etc.) |
| `scope`        | `u8`            | `0`        | Address scope (RT_SCOPE_*) |
| `peer`         | `?IPNet`        | `null`     | Peer address for point-to-point links |
| `broadcast`    | `?Address`      | `null`     | Broadcast address; auto-computed for IPv4 if not set |
| `preferred_lft`| `u32`           | `0`        | Preferred lifetime in seconds |
| `valid_lft`    | `u32`           | `0`        | Valid lifetime in seconds |
| `link_index`   | `i32`           | `0`        | Interface index this address belongs to |
| `protocol`     | `u8`            | `0`        | Address protocol (IFA_PROTO) |

**Methods:**

- `getLabel(self: *const Addr) []const u8`
- `setLabel(self: *Addr, lbl: []const u8) void` -- A label of more than 15 bytes is cut and sets `label_truncated`; requests then fail with `LabelTooLong`.
- `eql(self: *const Addr, other: *const Addr) bool` -- Compares IP and prefix length.
- `family(self: *const Addr) u8` -- Returns `FAMILY_V4` or `FAMILY_V6`.
- `ipNet(self: *const Addr) IPNet` -- Extracts the `IPNet` (ip + prefix_len).

### `IPNet`

An IP address with a prefix length.

| Field       | Type      | Description |
|-------------|-----------|-------------|
| `ip`        | `Address` | The IP address |
| `prefix_len`| `u8`     | CIDR prefix length |

**Methods:**

- `eql(self: *const IPNet, other: *const IPNet) bool`
- `contains(self: *const IPNet, addr: Address) bool` -- Tests whether `addr` falls within the subnet.

### `Route`

Represents a kernel routing table entry.

| Field        | Type            | Default      | Description |
|--------------|-----------------|--------------|-------------|
| `link_index` | `i32`           | `0`          | Output interface index |
| `scope`      | `Scope`         | `.universe`  | Route scope |
| `dst`        | `?IPNet`        | `null`       | Destination network; null means default route |
| `src`        | `?Address`      | `null`       | Preferred source address |
| `src_net`    | `?IPNet`        | `null`       | Source prefix packets must match (IPv6 only) |
| `gw`         | `?Address`      | `null`       | Gateway address |
| `protocol`   | `RouteProtocol` | `.boot`      | Who originated the route |
| `priority`   | `u32`           | `0`          | Route metric / priority |
| `family`     | `u8`            | `0`          | Address family; auto-detected from dst/gw/src if 0 |
| `table`      | `u32`           | `RT_TABLE_MAIN` | Routing table ID (254 = main) |
| `type_`      | `u8`            | `RTN_UNICAST`| Route type |
| `tos`        | `u8`            | `0`          | Type of service |
| `flags`      | `u32`           | `0`          | Route flags |
| `mtu`        | `u32`           | `0`          | Route MTU |
| `expires`    | `?u32`          | `null`       | Lifetime in seconds |
| `encap_ip6`  | `?Ip6tnlEncap`  | `null`       | IPv6 LWT tunnel encapsulation |
| `via`        | `?Address`      | `null`       | Gateway of another address family (`RTA_VIA`) |
| `nh_id`      | `u32`           | `0`          | Nexthop object or group id (`RTA_NH_ID`) |

**Methods:**

- `eql(self: *const Route, other: *const Route) bool` -- Compares the routing fields, nexthops and encapsulation; of the metrics only `hoplimit`, and no preference, lifetime or cache info.
- `setMultipath(self: *Route, nexthops: []const NexthopInfo) error{TooManyNexthops}!void` -- Sets the multipath nexthops (at most 16).
- `getMultipath(self: *const Route) []const NexthopInfo` -- The multipath nexthops.

### `Nexthop`

Represents a nexthop object or group.

| Field        | Type                     | Default  | Description |
|--------------|--------------------------|----------|-------------|
| `id`         | `u32`                    | `0`      | Nexthop id; 0 = kernel-assigned on add |
| `family`     | `u8`                     | `0`      | Address family; 0 = from the gateway, IPv4 without one |
| `blackhole`  | `bool`                   | `false`  | Drop packets |
| `oif`        | `u32`                    | `0`      | Output interface index |
| `gateway`    | `?Address`               | `null`   | Gateway address |
| `protocol`   | `RouteProtocol`          | `.unspec`| Who originated the nexthop |
| `group_type` | `u16`                    | `NEXTHOP_GRP_TYPE_MPATH` | Group type |
| `resilient`  | `?NexthopResilientGroup` | `null`   | `buckets`, `idle_timer`, `unbalanced_timer` (seconds), and the read-only `unbalanced_time` |

**Methods:**

- `setGroup(self: *Nexthop, members: []const NexthopGroupMember) error{TooManyNexthops}!void` -- Sets the group members (at most 32); each has an `id` and a `weight`.
- `getGroup(self: *const Nexthop) []const NexthopGroupMember` -- The group members.

### `Neigh`

Represents a neighbor (ARP/NDP) table entry.

| Field           | Type       | Default    | Description |
|-----------------|------------|------------|-------------|
| `link_index`    | `i32`      | `0`        | Interface index |
| `family`        | `u8`       | `0`        | Address family; auto-detected from IP if 0 |
| `state`         | `u16`      | `0`        | Neighbor state (NUD_* flags) |
| `type_`         | `u8`       | `0`        | Neighbor type |
| `flags`         | `u8`       | `0`        | Neighbor flags (NTF_*) |
| `flags_ext`     | `u32`      | `0`        | Extended neighbor flags |
| `ip`            | `Address`  | (required) | IP address of the neighbor |
| `hardware_addr` | `?[6]u8`   | `null`     | Link-layer (MAC) address |
| `vlan`          | `u16`      | `0`        | VLAN ID |
| `vni`           | `u32`      | `0`        | VNI (VXLAN network identifier) |
| `master_index`  | `i32`      | `0`        | Master device ifindex |

**Methods:**

- `eql(self: *const Neigh, other: *const Neigh) bool` -- Compares ip, link_index, and state.

### `Address`

A tagged union representing an IPv4 or IPv6 address.

```zig
pub const Address = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};
```

**Methods:**

- `toBytes(self: *const Address) []const u8` -- Returns a 4- or 16-byte slice.
- `fromSlice(data: []const u8) !Address` -- Constructs from a 4- or 16-byte slice; returns `InvalidAddressLength` otherwise.
- `eql(self: Address, other: Address) bool` -- Byte-wise equality; different families are never equal.
- `format(self: Address, writer: anytype) !void` -- Writes dotted-decimal (v4) or colon-hex (v6) representation.
- `isZero(self: *const Address) bool` -- True if all bytes are zero.

---

## Enums

### `LinkType`

Identifies the kind of network interface. 21 values:

| Value       | `toString()` output | Description |
|-------------|---------------------|-------------|
| `.device`   | `"device"`          | Physical device (default) |
| `.dummy`    | `"dummy"`           | Dummy interface |
| `.ifb`      | `"ifb"`             | Intermediate Functional Block |
| `.bridge`   | `"bridge"`          | Ethernet bridge |
| `.vlan`     | `"vlan"`            | 802.1Q VLAN |
| `.veth`     | `"veth"`            | Virtual ethernet pair |
| `.macvlan`  | `"macvlan"`         | MAC-based VLAN |
| `.macvtap`  | `"macvtap"`         | MAC-based TAP |
| `.tuntap`   | `"tuntap"`          | TUN/TAP device |
| `.vxlan`    | `"vxlan"`           | VXLAN tunnel |
| `.ipvlan`   | `"ipvlan"`          | IP-based VLAN |
| `.bond`     | `"bond"`            | Bonding (link aggregation) |
| `.geneve`   | `"geneve"`          | GENEVE tunnel |
| `.gretap`   | `"gretap"`          | GRE TAP tunnel |
| `.gretun`   | `"gre"`             | GRE tunnel |
| `.iptun`    | `"ipip"`            | IP-in-IP tunnel |
| `.ip6tnl`   | `"ip6tnl"`          | IPv6 tunnel |
| `.sit`      | `"sit"`             | IPv6-in-IPv4 (SIT) tunnel |
| `.vti`      | `"vti"`             | Virtual Tunnel Interface |
| `.vrf`      | `"vrf"`             | Virtual Routing and Forwarding |
| `.wireguard`| `"wireguard"`       | WireGuard tunnel |
| `.generic`  | `"generic"`         | Catch-all for unknown types |

**Methods:**

- `toString(self: LinkType) []const u8`
- `fromString(s: []const u8) LinkType` -- Returns `.generic` for unrecognized strings.

### `LinkOperState`

RFC 2863 operational state of an interface.

| Value             | Numeric | Description |
|-------------------|---------|-------------|
| `.unknown`        | 0       | State unknown |
| `.not_present`    | 1       | Interface not present |
| `.down`           | 2       | Interface is down |
| `.lower_layer_down`| 3      | Lower layer (e.g., carrier) is down |
| `.testing`        | 4       | In testing mode |
| `.dormant`        | 5       | Waiting for external event |
| `.up`             | 6       | Operational and ready |

**Methods:**

- `toString(self: LinkOperState) []const u8`

### `Scope`

Route scope values.

| Value      | Numeric | Description |
|------------|---------|-------------|
| `.universe`| 0       | Global scope (default) |
| `.site`    | 200     | Site-local (IPv6) |
| `.link`    | 253     | Link-local |
| `.host`    | 254     | Host-local (loopback) |
| `.nowhere` | 255     | Destination does not exist |

**Methods:**

- `toString(self: Scope) []const u8`

### `RouteProtocol`

Describes the origin of a route.

| Value       | Numeric | Description |
|-------------|---------|-------------|
| `.unspec`   | 0       | Unspecified |
| `.redirect` | 1       | ICMP redirect |
| `.kernel`   | 2       | Kernel-generated |
| `.boot`     | 3       | Added during boot (default) |
| `.static_`  | 4       | Administratively configured |
| `_`         |         | Supports arbitrary `u8` values via `@enumFromInt` |

---

## Utility Functions

Defined in `src/types.zig` and re-exported from the root module.

### `parseIPNet`

```zig
pub fn parseIPNet(cidr: []const u8) !IPNet
```

Parses a CIDR-notation string (e.g., `"192.168.1.0/24"` or `"fd00::1/64"`)
into an `IPNet`.

- **Errors** -- `InvalidCIDR`, `InvalidIP`.

### `parseIP`

```zig
pub fn parseIP(ip_str: []const u8) !Address
```

Parses a dotted-decimal IPv4 or colon-hex IPv6 string into an `Address`.
Detects IPv6 by the presence of a `:` character. Supports `::` abbreviation
for IPv6.

- **Errors** -- `InvalidIP`.

### `newIPNet`

```zig
pub fn newIPNet(ip: Address) IPNet
```

Creates a host-scoped `IPNet` from a single address: `/32` for IPv4, `/128`
for IPv6.

### `computeBroadcast`

```zig
pub fn computeBroadcast(ip: [4]u8, prefix_len: u8) [4]u8
```

Computes the broadcast address for an IPv4 network by setting all host bits
to 1. Used internally by `addrAdd` / `addrReplace` when no explicit broadcast
is provided and prefix length is less than 31.

---

## Constants

Defined in `src/nl.zig`.

### Address Families

| Constant     | Value | Description |
|--------------|-------|-------------|
| `FAMILY_ALL` | 0     | `AF_UNSPEC` -- match all families |
| `FAMILY_V4`  | 2     | `AF_INET` -- IPv4 |
| `FAMILY_V6`  | 10    | `AF_INET6` -- IPv6 |
| `FAMILY_MPLS`| 28    | `AF_MPLS` |

### Netlink Message Flags (`NLM_F_*`)

| Constant          | Value    | Description |
|-------------------|----------|-------------|
| `NLM_F_REQUEST`   | `0x0001` | Message is a request |
| `NLM_F_MULTI`     | `0x0002` | Multipart message |
| `NLM_F_ACK`       | `0x0004` | Request an acknowledgement |
| `NLM_F_DUMP`      | `0x0300` | `NLM_F_ROOT \| NLM_F_MATCH` -- dump request |
| `NLM_F_CREATE`    | `0x0400` | Create object if it does not exist |
| `NLM_F_EXCL`      | `0x0200` | Fail if object already exists |
| `NLM_F_REPLACE`   | `0x0100` | Replace existing object |
| `NLM_F_APPEND`    | `0x0800` | Append to existing set |

### Netlink Message Types (`NLMSG_*`)

| Constant        | Value | Description |
|-----------------|-------|-------------|
| `NLMSG_NOOP`    | 1     | No operation |
| `NLMSG_ERROR`   | 2     | Error or ACK response |
| `NLMSG_DONE`    | 3     | End of multipart dump |
| `NLMSG_OVERRUN` | 4     | Overrun notification |

### RTM Message Types

| Constant        | Value | Description |
|-----------------|-------|-------------|
| `RTM_NEWLINK`   | 16    | Create or modify a link |
| `RTM_DELLINK`   | 17    | Delete a link |
| `RTM_GETLINK`   | 18    | Get/dump links |
| `RTM_SETLINK`   | 19    | Set link attributes |
| `RTM_NEWADDR`   | 20    | Add an address |
| `RTM_DELADDR`   | 21    | Delete an address |
| `RTM_GETADDR`   | 22    | Get/dump addresses |
| `RTM_NEWROUTE`  | 24    | Add a route |
| `RTM_DELROUTE`  | 25    | Delete a route |
| `RTM_GETROUTE`  | 26    | Get/dump routes |
| `RTM_NEWNEIGH`  | 28    | Add a neighbor entry |
| `RTM_DELNEIGH`  | 29    | Delete a neighbor entry |
| `RTM_GETNEIGH`  | 30    | Get/dump neighbor entries |

### Interface Flags (`IFF_*`)

| Constant          | Value    | Description |
|-------------------|----------|-------------|
| `IFF_UP`          | `0x1`    | Interface is up |
| `IFF_BROADCAST`   | `0x2`    | Valid broadcast address set |
| `IFF_LOOPBACK`    | `0x8`    | Loopback interface |
| `IFF_POINTOPOINT` | `0x10`   | Point-to-point link |
| `IFF_NOARP`       | `0x80`   | No ARP protocol |
| `IFF_PROMISC`     | `0x100`  | Promiscuous mode |
| `IFF_ALLMULTI`     | `0x200`  | Receive all multicast |
| `IFF_MULTICAST`   | `0x1000` | Supports multicast |

### Neighbor States (`NUD_*`)

| Constant         | Value  | Description |
|------------------|--------|-------------|
| `NUD_NONE`       | `0x00` | No state |
| `NUD_INCOMPLETE` | `0x01` | Resolution in progress |
| `NUD_REACHABLE`  | `0x02` | Confirmed reachable |
| `NUD_STALE`      | `0x04` | Reachability unconfirmed |
| `NUD_DELAY`      | `0x08` | Waiting for confirmation |
| `NUD_PROBE`      | `0x10` | Actively probing |
| `NUD_FAILED`     | `0x20` | Resolution failed |
| `NUD_NOARP`      | `0x40` | No ARP needed (static) |
| `NUD_PERMANENT`  | `0x80` | Permanent static entry |

### Neighbor Flags (`NTF_*`)

| Constant    | Value  | Description |
|-------------|--------|-------------|
| `NTF_USE`   | `0x01` | Use this entry for output |
| `NTF_SELF`  | `0x02` | Local station (FDB) |
| `NTF_MASTER`| `0x04` | Bridged entry |
| `NTF_PROXY` | `0x08` | Proxy ARP/NDP entry |

### Route Tables

| Constant          | Value | Description |
|-------------------|-------|-------------|
| `RT_TABLE_UNSPEC` | 0     | Unspecified |
| `RT_TABLE_MAIN`   | 254   | Main routing table (default) |
| `RT_TABLE_LOCAL`  | 255   | Local routing table |

### Route Types (`RTN_*`)

| Constant          | Value | Description |
|-------------------|-------|-------------|
| `RTN_UNSPEC`      | 0     | Unspecified |
| `RTN_UNICAST`     | 1     | Gateway or direct route |
| `RTN_LOCAL`       | 2     | Local interface route |
| `RTN_BROADCAST`   | 3     | Broadcast route |
| `RTN_UNREACHABLE` | 7     | Destination unreachable |
