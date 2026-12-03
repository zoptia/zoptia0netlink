// Lightweight tunnel encapsulations of routes (RTA_ENCAP_TYPE / RTA_ENCAP)
// and MPLS label stacks: the value types and their wire encoders/decoders.
const std = @import("std");
const nl = @import("nl.zig");
const types = @import("types.zig");
const native_endian = @import("builtin").target.cpu.arch.endian();

// LWT encapsulation types beyond the ones in nl.zig (enum lwtunnel_encap_types).
pub const LWTUNNEL_ENCAP_SEG6_LOCAL: u16 = 7;
pub const LWTUNNEL_ENCAP_RPL: u16 = 8;
pub const LWTUNNEL_ENCAP_IOAM6: u16 = 9;
pub const LWTUNNEL_ENCAP_XFRM: u16 = 10;

// MPLS tunnel attributes (RTA_ENCAP of type LWTUNNEL_ENCAP_MPLS).
pub const MPLS_IPTUNNEL_DST: u16 = 1;
pub const MPLS_IPTUNNEL_TTL: u16 = 2;

// Layout of an MPLS label stack entry.
pub const MPLS_LS_LABEL_SHIFT: u5 = 12;
pub const MPLS_LS_S_SHIFT: u5 = 8;
// Largest value of the 20-bit label field.
pub const MPLS_LABEL_MAX: u32 = 0xFFFFF;

// IPv4 tunnel attributes (RTA_ENCAP of type LWTUNNEL_ENCAP_IP).
pub const LWTUNNEL_IP_ID: u16 = 1;
pub const LWTUNNEL_IP_DST: u16 = 2;
pub const LWTUNNEL_IP_SRC: u16 = 3;
pub const LWTUNNEL_IP_TTL: u16 = 4;
pub const LWTUNNEL_IP_TOS: u16 = 5;
pub const LWTUNNEL_IP_FLAGS: u16 = 6;
pub const LWTUNNEL_IP_PAD: u16 = 7;
pub const LWTUNNEL_IP_OPTS: u16 = 8;

// Segment routing tunnel attributes (RTA_ENCAP of type LWTUNNEL_ENCAP_SEG6).
pub const SEG6_IPTUNNEL_SRH: u16 = 1;
pub const SEG6_IPTUNNEL_SRC: u16 = 2;

// Segment routing encapsulation modes.
pub const SEG6_IPTUN_MODE_INLINE: u32 = 0;
pub const SEG6_IPTUN_MODE_ENCAP: u32 = 1;
pub const SEG6_IPTUN_MODE_L2ENCAP: u32 = 2;
pub const SEG6_IPTUN_MODE_ENCAP_RED: u32 = 3;
pub const SEG6_IPTUN_MODE_L2ENCAP_RED: u32 = 4;

// Routing header type of a segment routing header.
pub const IPV6_SRCRT_TYPE_4: u8 = 4;

// seg6local attributes (RTA_ENCAP of type LWTUNNEL_ENCAP_SEG6_LOCAL).
pub const SEG6_LOCAL_ACTION: u16 = 1;
pub const SEG6_LOCAL_SRH: u16 = 2;
pub const SEG6_LOCAL_TABLE: u16 = 3;
pub const SEG6_LOCAL_NH4: u16 = 4;
pub const SEG6_LOCAL_NH6: u16 = 5;
pub const SEG6_LOCAL_IIF: u16 = 6;
pub const SEG6_LOCAL_OIF: u16 = 7;
pub const SEG6_LOCAL_BPF: u16 = 8;
pub const SEG6_LOCAL_VRFTABLE: u16 = 9;
pub const SEG6_LOCAL_COUNTERS: u16 = 10;
pub const SEG6_LOCAL_FLAVORS: u16 = 11;

// seg6local actions.
pub const SEG6_LOCAL_ACTION_END: u32 = 1;
pub const SEG6_LOCAL_ACTION_END_X: u32 = 2;
pub const SEG6_LOCAL_ACTION_END_T: u32 = 3;
pub const SEG6_LOCAL_ACTION_END_DX2: u32 = 4;
pub const SEG6_LOCAL_ACTION_END_DX6: u32 = 5;
pub const SEG6_LOCAL_ACTION_END_DX4: u32 = 6;
pub const SEG6_LOCAL_ACTION_END_DT6: u32 = 7;
pub const SEG6_LOCAL_ACTION_END_DT4: u32 = 8;
pub const SEG6_LOCAL_ACTION_END_B6: u32 = 9;
pub const SEG6_LOCAL_ACTION_END_B6_ENCAPS: u32 = 10;
pub const SEG6_LOCAL_ACTION_END_BM: u32 = 11;
pub const SEG6_LOCAL_ACTION_END_S: u32 = 12;
pub const SEG6_LOCAL_ACTION_END_AS: u32 = 13;
pub const SEG6_LOCAL_ACTION_END_AM: u32 = 14;
pub const SEG6_LOCAL_ACTION_END_BPF: u32 = 15;
pub const SEG6_LOCAL_ACTION_END_DT46: u32 = 16;

// Nested attributes of SEG6_LOCAL_BPF.
pub const SEG6_LOCAL_BPF_PROG: u16 = 1;
pub const SEG6_LOCAL_BPF_PROG_NAME: u16 = 2;

// Nested attributes of SEG6_LOCAL_COUNTERS.
pub const SEG6_LOCAL_CNT_PAD: u16 = 1;
pub const SEG6_LOCAL_CNT_PACKETS: u16 = 2;
pub const SEG6_LOCAL_CNT_BYTES: u16 = 3;
pub const SEG6_LOCAL_CNT_ERRORS: u16 = 4;

// Nested attributes of SEG6_LOCAL_FLAVORS.
pub const SEG6_LOCAL_FLV_OPERATION: u16 = 1;
pub const SEG6_LOCAL_FLV_LCBLOCK_BITS: u16 = 2;
pub const SEG6_LOCAL_FLV_LCNODE_FN_BITS: u16 = 3;

// Flavor operations; SEG6_LOCAL_FLV_OPERATION is a mask of 1 << operation.
pub const SEG6_LOCAL_FLV_OP_PSP: u5 = 1;
pub const SEG6_LOCAL_FLV_OP_USP: u5 = 2;
pub const SEG6_LOCAL_FLV_OP_USD: u5 = 3;
pub const SEG6_LOCAL_FLV_OP_NEXT_CSID: u5 = 4;

// BPF tunnel attributes (RTA_ENCAP of type LWTUNNEL_ENCAP_BPF).
pub const LWT_BPF_IN: u16 = 1;
pub const LWT_BPF_OUT: u16 = 2;
pub const LWT_BPF_XMIT: u16 = 3;
pub const LWT_BPF_XMIT_HEADROOM: u16 = 4;
pub const LWT_BPF_PROG_FD: u16 = 1;
pub const LWT_BPF_PROG_NAME: u16 = 2;
pub const LWT_BPF_MAX_HEADROOM: u32 = 256;

// Maximum number of labels an MplsStack carries inline.
pub const max_mpls_labels = 8;
// Maximum number of segments a SegmentList carries inline.
pub const max_seg6_segments = 8;
// Maximum length of a BPF program name.
pub const max_bpf_name = 64;

pub const EncodeError = error{
    // The encapsulation cannot be expressed as a valid request: an MPLS
    // label wider than 20 bits, an empty label stack or segment list, a BPF
    // encapsulation without programs, an oversized headroom, or an
    // encapsulation of unknown type.
    InvalidEncap,
};

pub const DecodeError = error{
    // The payload is truncated or malformed.
    InvalidEncap,
    // The payload holds more labels or segments than fit inline.
    EncapTooLarge,
};

// Appends netlink attributes to a fixed buffer. Once something does not fit,
// `overflowed` is set and every later write is dropped.
pub const AttrWriter = struct {
    buf: []u8,
    len: usize = 0,
    overflowed: bool = false,

    // Claim `n` bytes plus padding to the attribute alignment, zeroed.
    fn reserve(self: *AttrWriter, n: usize) ?[]u8 {
        const aligned = std.mem.alignForward(usize, n, nl.RTA_ALIGNTO);
        if (self.overflowed or aligned > self.buf.len - self.len) {
            self.overflowed = true;
            return null;
        }
        const out = self.buf[self.len..][0..aligned];
        @memset(out, 0);
        self.len += aligned;
        return out[0..n];
    }

    // Append one attribute with the given payload.
    pub fn put(self: *AttrWriter, attr_type: u16, data: []const u8) void {
        const total = @sizeOf(nl.RtAttrHdr) + data.len;
        if (total > std.math.maxInt(u16)) {
            self.overflowed = true;
            return;
        }
        const out = self.reserve(total) orelse return;
        std.mem.writeInt(u16, out[0..2], @intCast(total), native_endian);
        std.mem.writeInt(u16, out[2..4], attr_type, native_endian);
        @memcpy(out[4..], data);
    }

    // Append a string attribute, terminated by a zero byte.
    pub fn putString(self: *AttrWriter, attr_type: u16, text: []const u8) void {
        const total = @sizeOf(nl.RtAttrHdr) + text.len + 1;
        if (total > std.math.maxInt(u16)) {
            self.overflowed = true;
            return;
        }
        const out = self.reserve(total) orelse return;
        std.mem.writeInt(u16, out[0..2], @intCast(total), native_endian);
        std.mem.writeInt(u16, out[2..4], attr_type, native_endian);
        @memcpy(out[4..][0..text.len], text);
    }

    // Append bytes that are not an attribute, such as a fixed header.
    pub fn putRaw(self: *AttrWriter, data: []const u8) void {
        const out = self.reserve(data.len) orelse return;
        @memcpy(out, data);
    }

    // Open a nested attribute; pass the returned offset to `end`.
    pub fn begin(self: *AttrWriter, attr_type: u16) usize {
        const start = self.len;
        const out = self.reserve(@sizeOf(nl.RtAttrHdr)) orelse return start;
        std.mem.writeInt(u16, out[2..4], attr_type, native_endian);
        return start;
    }

    // Close the nested attribute opened at `start` by writing its length.
    pub fn end(self: *AttrWriter, start: usize) void {
        if (self.overflowed) return;
        const total = self.len - start;
        if (total > std.math.maxInt(u16)) {
            self.overflowed = true;
            return;
        }
        std.mem.writeInt(u16, self.buf[start..][0..2], @intCast(total), native_endian);
    }

    pub fn written(self: *const AttrWriter) []const u8 {
        return self.buf[0..self.len];
    }
};

// MplsStack is a stack of MPLS labels, outermost first.
pub const MplsStack = struct {
    labels: [max_mpls_labels]u32 = @splat(0),
    len: u8 = 0,

    pub fn init(labels: []const u32) error{TooManyLabels}!MplsStack {
        if (labels.len > max_mpls_labels) return error.TooManyLabels;
        var stack = MplsStack{ .len = @intCast(labels.len) };
        @memcpy(stack.labels[0..labels.len], labels);
        return stack;
    }

    pub fn slice(self: *const MplsStack) []const u32 {
        return self.labels[0..self.len];
    }

    pub fn eql(self: *const MplsStack, other: *const MplsStack) bool {
        return std.mem.eql(u32, self.slice(), other.slice());
    }

    // Prints the labels separated by slashes, like `100/200`.
    pub fn format(self: MplsStack, writer: anytype) !void {
        for (self.slice(), 0..) |label, i| {
            if (i > 0) try writer.writeAll("/");
            try writer.print("{d}", .{label});
        }
    }
};

// One label stack entry in network byte order: the label in the upper 20
// bits and, on the last entry, the bottom-of-stack bit. Traffic class and
// TTL are zero.
pub fn encodeMplsLabel(label: u32, bottom_of_stack: bool) EncodeError![4]u8 {
    if (label > MPLS_LABEL_MAX) return error.InvalidEncap;
    var entry = label << MPLS_LS_LABEL_SHIFT;
    if (bottom_of_stack) entry |= @as(u32, 1) << MPLS_LS_S_SHIFT;
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, entry, .big);
    return buf;
}

// Encode a label stack into `buf` and return the bytes used, 4 per label.
pub fn encodeMplsStack(buf: *[max_mpls_labels * 4]u8, stack: *const MplsStack) EncodeError![]const u8 {
    const labels = stack.slice();
    for (labels, 0..) |label, i| {
        buf[i * 4 ..][0..4].* = try encodeMplsLabel(label, i == labels.len - 1);
    }
    return buf[0 .. labels.len * 4];
}

// Decode a label stack, stopping at the bottom-of-stack entry.
pub fn decodeMplsStack(data: []const u8) DecodeError!MplsStack {
    if (data.len % 4 != 0) return error.InvalidEncap;
    var stack = MplsStack{};
    var rest = data;
    while (rest.len > 0) : (rest = rest[4..]) {
        if (stack.len == max_mpls_labels) return error.EncapTooLarge;
        const entry = std.mem.readInt(u32, rest[0..4], .big);
        stack.labels[stack.len] = entry >> MPLS_LS_LABEL_SHIFT;
        stack.len += 1;
        if ((entry >> MPLS_LS_S_SHIFT) & 1 != 0) break;
    }
    return stack;
}

// SegmentList is the segment list of a segment routing header, in the order
// of the header: the first entry is the last segment to visit.
pub const SegmentList = struct {
    addrs: [max_seg6_segments][16]u8 = @splat(@splat(0)),
    len: u8 = 0,

    pub fn init(segments: []const [16]u8) error{TooManySegments}!SegmentList {
        if (segments.len > max_seg6_segments) return error.TooManySegments;
        var list = SegmentList{ .len = @intCast(segments.len) };
        @memcpy(list.addrs[0..segments.len], segments);
        return list;
    }

    pub fn slice(self: *const SegmentList) []const [16]u8 {
        return self.addrs[0..self.len];
    }

    pub fn eql(self: *const SegmentList, other: *const SegmentList) bool {
        if (self.len != other.len) return false;
        for (self.slice(), other.slice()) |a, b| {
            if (!std.mem.eql(u8, &a, &b)) return false;
        }
        return true;
    }

    // Prints `segs 2 [ first second ]` in the order the segments are
    // visited, which is the reverse of the header order.
    pub fn format(self: SegmentList, writer: anytype) !void {
        try writer.print("segs {d} [ ", .{self.len});
        var i: usize = self.len;
        while (i > 0) : (i -= 1) {
            try (nl.Address{ .v6 = self.addrs[i - 1] }).format(writer);
            try writer.writeAll(" ");
        }
        try writer.writeAll("]");
    }
};

const srh_header_len = 8;

// Encode a segment routing header (struct ipv6_sr_hdr followed by the
// segments) into `buf` and return the bytes used.
pub fn encodeSrh(buf: *[srh_header_len + max_seg6_segments * 16]u8, segments: *const SegmentList) EncodeError![]const u8 {
    const n: usize = segments.len;
    if (n == 0) return error.InvalidEncap;
    buf[0] = 0; // next header, filled in by the kernel
    buf[1] = @intCast(n * 2); // header length in 8-byte units, not counting the first 8 bytes
    buf[2] = IPV6_SRCRT_TYPE_4;
    buf[3] = @intCast(n - 1); // segments left
    buf[4] = @intCast(n - 1); // index of the last entry
    buf[5] = 0; // flags
    buf[6] = 0; // tag
    buf[7] = 0;
    for (segments.slice(), 0..) |seg, i| {
        buf[srh_header_len + i * 16 ..][0..16].* = seg;
    }
    return buf[0 .. srh_header_len + n * 16];
}

// Decode the segment list of a segment routing header. Anything after the
// segments (TLVs such as an HMAC) is ignored.
pub fn decodeSrh(data: []const u8) DecodeError!SegmentList {
    if (data.len < srh_header_len) return error.InvalidEncap;
    const total = (@as(usize, data[1]) + 1) * 8;
    if (total > data.len) return error.InvalidEncap;
    const n = @as(usize, data[4]) + 1;
    if (srh_header_len + n * 16 > total) return error.InvalidEncap;
    if (n > max_seg6_segments) return error.EncapTooLarge;
    var list = SegmentList{ .len = @intCast(n) };
    for (0..n) |i| {
        list.addrs[i] = data[srh_header_len + i * 16 ..][0..16].*;
    }
    return list;
}

// MplsEncap pushes a label stack onto packets of an IP route.
pub const MplsEncap = struct {
    labels: MplsStack = .{},
    // TTL of the pushed labels; 0 copies it from the IP header. null leaves
    // the choice to the kernel's defaults.
    ttl: ?u8 = null,

    pub fn eql(self: *const MplsEncap, other: *const MplsEncap) bool {
        return self.labels.eql(&other.labels) and std.meta.eql(self.ttl, other.ttl);
    }

    pub fn format(self: MplsEncap, writer: anytype) !void {
        try self.labels.format(writer);
        if (self.ttl) |ttl| try writer.print(" ttl {d}", .{ttl});
    }
};

pub fn encodeMplsEncap(w: *AttrWriter, encap: *const MplsEncap) EncodeError!void {
    if (encap.labels.len == 0) return error.InvalidEncap;
    var buf: [max_mpls_labels * 4]u8 = undefined;
    w.put(MPLS_IPTUNNEL_DST, try encodeMplsStack(&buf, &encap.labels));
    if (encap.ttl) |ttl| w.put(MPLS_IPTUNNEL_TTL, &.{ttl});
}

pub fn decodeMplsEncap(data: []const u8) DecodeError!MplsEncap {
    var encap = MplsEncap{};
    var have_dst = false;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            MPLS_IPTUNNEL_DST => {
                encap.labels = try decodeMplsStack(attr.data);
                have_dst = true;
            },
            MPLS_IPTUNNEL_TTL => {
                if (attr.data.len < 1) return error.InvalidEncap;
                encap.ttl = attr.data[0];
            },
            else => {},
        }
    }
    if (!have_dst) return error.InvalidEncap;
    return encap;
}

// IpEncap sends packets of a route through a collect-metadata IPv4 tunnel
// device (LWTUNNEL_ENCAP_IP). The id and flags are in host byte order here
// and in network byte order on the wire.
pub const IpEncap = struct {
    id: u64 = 0,
    dst: ?[4]u8 = null,
    src: ?[4]u8 = null,
    tos: u8 = 0,
    ttl: u8 = 0,
    flags: u16 = 0,

    pub fn eql(self: *const IpEncap, other: *const IpEncap) bool {
        return std.meta.eql(self.*, other.*);
    }

    pub fn format(self: IpEncap, writer: anytype) !void {
        try writer.print("id {d} src ", .{self.id});
        try (nl.Address{ .v4 = self.src orelse @splat(0) }).format(writer);
        try writer.writeAll(" dst ");
        try (nl.Address{ .v4 = self.dst orelse @splat(0) }).format(writer);
        try writer.print(" ttl {d} tos {d} flags 0x{x:0>4}", .{ self.ttl, self.tos, self.flags });
    }
};

pub fn encodeIpEncap(w: *AttrWriter, encap: *const IpEncap) void {
    var id: [8]u8 = undefined;
    std.mem.writeInt(u64, &id, encap.id, .big);
    w.put(LWTUNNEL_IP_ID, &id);
    if (encap.dst) |dst| w.put(LWTUNNEL_IP_DST, &dst);
    if (encap.src) |src| w.put(LWTUNNEL_IP_SRC, &src);
    w.put(LWTUNNEL_IP_TTL, &.{encap.ttl});
    w.put(LWTUNNEL_IP_TOS, &.{encap.tos});
    w.put(LWTUNNEL_IP_FLAGS, &nl.uint16AttrBE(encap.flags));
}

pub fn decodeIpEncap(data: []const u8) IpEncap {
    var encap = IpEncap{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            LWTUNNEL_IP_ID => {
                if (d.len >= 8) encap.id = std.mem.readInt(u64, d[0..8], .big);
            },
            LWTUNNEL_IP_DST => {
                if (d.len == 4) encap.dst = d[0..4].*;
            },
            LWTUNNEL_IP_SRC => {
                if (d.len == 4) encap.src = d[0..4].*;
            },
            LWTUNNEL_IP_TTL => {
                if (d.len >= 1) encap.ttl = d[0];
            },
            LWTUNNEL_IP_TOS => {
                if (d.len >= 1) encap.tos = d[0];
            },
            LWTUNNEL_IP_FLAGS => {
                if (d.len >= 2) encap.flags = std.mem.readInt(u16, d[0..2], .big);
            },
            else => {},
        }
    }
    return encap;
}

// Serialize an Ip6tnlEncap as LWTUNNEL_IP6_* attributes; the id and flags
// are in network byte order on the wire.
pub fn encodeIp6tnlEncap(w: *AttrWriter, encap: *const types.Ip6tnlEncap) void {
    var id: [8]u8 = undefined;
    std.mem.writeInt(u64, &id, encap.id, .big);
    w.put(nl.LWTUNNEL_IP6_ID, &id);
    if (encap.dst) |dst| w.put(nl.LWTUNNEL_IP6_DST, &dst);
    if (encap.src) |src| w.put(nl.LWTUNNEL_IP6_SRC, &src);
    w.put(nl.LWTUNNEL_IP6_HOPLIMIT, &.{encap.hoplimit});
    w.put(nl.LWTUNNEL_IP6_TC, &.{encap.tc});
    w.put(nl.LWTUNNEL_IP6_FLAGS, &nl.uint16AttrBE(encap.flags));
}

pub fn decodeIp6tnlEncap(data: []const u8) types.Ip6tnlEncap {
    var encap = types.Ip6tnlEncap{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            nl.LWTUNNEL_IP6_ID => {
                if (d.len >= 8) encap.id = std.mem.readInt(u64, d[0..8], .big);
            },
            nl.LWTUNNEL_IP6_DST => {
                if (d.len == 16) encap.dst = d[0..16].*;
            },
            nl.LWTUNNEL_IP6_SRC => {
                if (d.len == 16) encap.src = d[0..16].*;
            },
            nl.LWTUNNEL_IP6_HOPLIMIT => {
                if (d.len >= 1) encap.hoplimit = d[0];
            },
            nl.LWTUNNEL_IP6_TC => {
                if (d.len >= 1) encap.tc = d[0];
            },
            nl.LWTUNNEL_IP6_FLAGS => {
                if (d.len >= 2) encap.flags = std.mem.readInt(u16, d[0..2], .big);
            },
            else => {},
        }
    }
    return encap;
}

fn ip6tnlEql(a: *const types.Ip6tnlEncap, b: *const types.Ip6tnlEncap) bool {
    return std.meta.eql(a.*, b.*);
}

fn formatIp6tnl(encap: *const types.Ip6tnlEncap, writer: anytype) !void {
    try writer.print("id {d} src ", .{encap.id});
    try (nl.Address{ .v6 = encap.src orelse @splat(0) }).format(writer);
    try writer.writeAll(" dst ");
    try (nl.Address{ .v6 = encap.dst orelse @splat(0) }).format(writer);
    try writer.print(" hoplimit {d} tc {d} flags 0x{x:0>4}", .{ encap.hoplimit, encap.tc, encap.flags });
}

// The name `ip route` prints for a segment routing encapsulation mode.
pub fn seg6ModeString(mode: u32) []const u8 {
    return switch (mode) {
        SEG6_IPTUN_MODE_INLINE => "inline",
        SEG6_IPTUN_MODE_ENCAP => "encap",
        SEG6_IPTUN_MODE_L2ENCAP => "l2encap",
        SEG6_IPTUN_MODE_ENCAP_RED => "encap.red",
        SEG6_IPTUN_MODE_L2ENCAP_RED => "l2encap.red",
        else => "unknown",
    };
}

// Seg6Encap steers packets of a route through a list of IPv6 segments.
pub const Seg6Encap = struct {
    // One of SEG6_IPTUN_MODE_*.
    mode: u32 = SEG6_IPTUN_MODE_INLINE,
    segments: SegmentList = .{},
    // Source address of the outer header in the encap modes; null lets the
    // kernel choose.
    src: ?[16]u8 = null,

    pub fn eql(self: *const Seg6Encap, other: *const Seg6Encap) bool {
        return self.mode == other.mode and
            self.segments.eql(&other.segments) and
            std.meta.eql(self.src, other.src);
    }

    // Prints like `mode encap segs 2 [ fc00:a000::11 fc00:a000::12 ]`.
    pub fn format(self: Seg6Encap, writer: anytype) !void {
        try writer.print("mode {s} ", .{seg6ModeString(self.mode)});
        try self.segments.format(writer);
        if (self.src) |src| {
            try writer.writeAll(" src ");
            try (nl.Address{ .v6 = src }).format(writer);
        }
    }
};

// SEG6_IPTUNNEL_SRH holds a struct seg6_iptunnel_encap: the mode as a
// native-endian int followed by the segment routing header.
pub fn encodeSeg6Encap(w: *AttrWriter, encap: *const Seg6Encap) EncodeError!void {
    var srh_buf: [srh_header_len + max_seg6_segments * 16]u8 = undefined;
    const srh = try encodeSrh(&srh_buf, &encap.segments);
    const start = w.begin(SEG6_IPTUNNEL_SRH);
    w.putRaw(&nl.uint32Attr(encap.mode));
    w.putRaw(srh);
    w.end(start);
    if (encap.src) |src| w.put(SEG6_IPTUNNEL_SRC, &src);
}

pub fn decodeSeg6Encap(data: []const u8) DecodeError!Seg6Encap {
    var encap = Seg6Encap{};
    var have_srh = false;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            SEG6_IPTUNNEL_SRH => {
                if (attr.data.len < 4) return error.InvalidEncap;
                encap.mode = nl.readUint32(attr.data);
                encap.segments = try decodeSrh(attr.data[4..]);
                have_srh = true;
            },
            SEG6_IPTUNNEL_SRC => {
                if (attr.data.len != 16) return error.InvalidEncap;
                encap.src = attr.data[0..16].*;
            },
            else => {},
        }
    }
    if (!have_srh) return error.InvalidEncap;
    return encap;
}

// BpfProg names a BPF program attached to a route.
pub const BpfProg = struct {
    // In a request, the file descriptor of the loaded program. In a listed
    // seg6local encapsulation, the id of the program. The kernel does not
    // report it for a BPF encapsulation, which leaves it 0.
    fd: u32 = 0,
    name: [max_bpf_name]u8 = @splat(0),
    name_len: u8 = 0,

    pub fn init(fd: u32, name: []const u8) error{NameTooLong}!BpfProg {
        if (name.len > max_bpf_name) return error.NameTooLong;
        var prog = BpfProg{ .fd = fd, .name_len = @intCast(name.len) };
        @memcpy(prog.name[0..name.len], name);
        return prog;
    }

    pub fn getName(self: *const BpfProg) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn eql(self: *const BpfProg, other: *const BpfProg) bool {
        return self.fd == other.fd and std.mem.eql(u8, self.getName(), other.getName());
    }
};

fn optProgEql(a: ?BpfProg, b: ?BpfProg) bool {
    const x = a orelse return b == null;
    const y = b orelse return false;
    return x.eql(&y);
}

// The fd and name attributes of a program; LWT_BPF_PROG_* and
// SEG6_LOCAL_BPF_PROG* share their numbering.
fn encodeBpfProg(w: *AttrWriter, attr_type: u16, prog: *const BpfProg) void {
    const start = w.begin(attr_type | nl.NLA_F_NESTED);
    if (prog.fd != 0) w.put(LWT_BPF_PROG_FD, &nl.uint32Attr(prog.fd));
    if (prog.name_len > 0) w.putString(LWT_BPF_PROG_NAME, prog.getName());
    w.end(start);
}

// A program name longer than max_bpf_name is truncated.
fn decodeBpfProg(data: []const u8) DecodeError!BpfProg {
    var prog = BpfProg{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            LWT_BPF_PROG_FD => {
                if (attr.data.len < 4) return error.InvalidEncap;
                prog.fd = nl.readUint32(attr.data);
            },
            LWT_BPF_PROG_NAME => {
                const text_end = std.mem.indexOfScalar(u8, attr.data, 0) orelse attr.data.len;
                const n = @min(text_end, max_bpf_name);
                @memcpy(prog.name[0..n], attr.data[0..n]);
                prog.name_len = @intCast(n);
            },
            else => {},
        }
    }
    return prog;
}

// BpfEncap runs BPF programs of type BPF_PROG_TYPE_LWT_* on packets of a
// route: on input, on output and on transmit.
pub const BpfEncap = struct {
    in: ?BpfProg = null,
    out: ?BpfProg = null,
    xmit: ?BpfProg = null,
    // Headroom the transmit program needs, at most LWT_BPF_MAX_HEADROOM.
    // The kernel does not report it back.
    headroom: u32 = 0,

    pub fn eql(self: *const BpfEncap, other: *const BpfEncap) bool {
        return self.headroom == other.headroom and
            optProgEql(self.in, other.in) and
            optProgEql(self.out, other.out) and
            optProgEql(self.xmit, other.xmit);
    }

    // Prints like `in: name out: name xmit: name xmit headroom: 16`.
    pub fn format(self: BpfEncap, writer: anytype) !void {
        var sep: []const u8 = "";
        const progs = [_]struct { []const u8, ?BpfProg }{ .{ "in", self.in }, .{ "out", self.out }, .{ "xmit", self.xmit } };
        for (progs) |entry| {
            const prog = entry[1] orelse continue;
            try writer.print("{s}{s}: {s}", .{ sep, entry[0], prog.getName() });
            sep = " ";
        }
        if (self.headroom > 0) try writer.print("{s}xmit headroom: {d}", .{ sep, self.headroom });
    }
};

pub fn encodeBpfEncap(w: *AttrWriter, encap: *const BpfEncap) EncodeError!void {
    if (encap.in == null and encap.out == null and encap.xmit == null) return error.InvalidEncap;
    if (encap.headroom > LWT_BPF_MAX_HEADROOM) return error.InvalidEncap;
    if (encap.in) |prog| encodeBpfProg(w, LWT_BPF_IN, &prog);
    if (encap.out) |prog| encodeBpfProg(w, LWT_BPF_OUT, &prog);
    if (encap.xmit) |prog| encodeBpfProg(w, LWT_BPF_XMIT, &prog);
    if (encap.headroom > 0) w.put(LWT_BPF_XMIT_HEADROOM, &nl.uint32Attr(encap.headroom));
}

pub fn decodeBpfEncap(data: []const u8) DecodeError!BpfEncap {
    var encap = BpfEncap{};
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        switch (attr.type_) {
            LWT_BPF_IN => encap.in = try decodeBpfProg(attr.data),
            LWT_BPF_OUT => encap.out = try decodeBpfProg(attr.data),
            LWT_BPF_XMIT => encap.xmit = try decodeBpfProg(attr.data),
            LWT_BPF_XMIT_HEADROOM => {
                if (attr.data.len < 4) return error.InvalidEncap;
                encap.headroom = nl.readUint32(attr.data);
            },
            else => {},
        }
    }
    return encap;
}

// The name `ip route` prints for a seg6local action.
pub fn seg6LocalActionString(action: u32) []const u8 {
    return switch (action) {
        SEG6_LOCAL_ACTION_END => "End",
        SEG6_LOCAL_ACTION_END_X => "End.X",
        SEG6_LOCAL_ACTION_END_T => "End.T",
        SEG6_LOCAL_ACTION_END_DX2 => "End.DX2",
        SEG6_LOCAL_ACTION_END_DX6 => "End.DX6",
        SEG6_LOCAL_ACTION_END_DX4 => "End.DX4",
        SEG6_LOCAL_ACTION_END_DT6 => "End.DT6",
        SEG6_LOCAL_ACTION_END_DT4 => "End.DT4",
        SEG6_LOCAL_ACTION_END_B6 => "End.B6",
        SEG6_LOCAL_ACTION_END_B6_ENCAPS => "End.B6.Encaps",
        SEG6_LOCAL_ACTION_END_BM => "End.BM",
        SEG6_LOCAL_ACTION_END_S => "End.S",
        SEG6_LOCAL_ACTION_END_AS => "End.AS",
        SEG6_LOCAL_ACTION_END_AM => "End.AM",
        SEG6_LOCAL_ACTION_END_BPF => "End.BPF",
        SEG6_LOCAL_ACTION_END_DT46 => "End.DT46",
        else => "unknown",
    };
}

// Counters of a seg6local behavior: packets and bytes processed correctly,
// and packets that failed.
pub const Seg6LocalCounters = struct {
    packets: u64 = 0,
    bytes: u64 = 0,
    errors: u64 = 0,
};

// Flavors of a seg6local End behavior.
pub const Seg6LocalFlavors = struct {
    // Mask of 1 << SEG6_LOCAL_FLV_OP_*.
    operations: u32 = 0,
    // Locator block and node function lengths of the NEXT-C-SID flavor;
    // null leaves the kernel's defaults.
    lcblock_bits: ?u8 = null,
    lcnode_fn_bits: ?u8 = null,
};

// Seg6LocalEncap applies a segment routing behavior to packets whose
// destination matches the route. Which parameters apply depends on the
// action; a parameter is sent, and was reported, when it is not null.
pub const Seg6LocalEncap = struct {
    // One of SEG6_LOCAL_ACTION_*.
    action: u32 = 0,
    // Segments to push (End.B6 and End.B6.Encaps); null when there is no
    // segment routing header.
    segments: ?SegmentList = null,
    // Routing table to look the next segment or the inner packet up in.
    table: ?u32 = null,
    // Table of the VRF to deliver the inner packet to.
    vrf_table: ?u32 = null,
    nh4: ?[4]u8 = null,
    nh6: ?[16]u8 = null,
    iif: ?u32 = null,
    oif: ?u32 = null,
    // Program of the End.BPF action.
    bpf: ?BpfProg = null,
    // Set (to any value) in a request to make the kernel count; holds the
    // counts in a listed route.
    counters: ?Seg6LocalCounters = null,
    flavors: ?Seg6LocalFlavors = null,

    // Counter values are not compared, only whether counting is enabled.
    pub fn eql(self: *const Seg6LocalEncap, other: *const Seg6LocalEncap) bool {
        const segments_eql = if (self.segments) |a|
            (if (other.segments) |b| a.eql(&b) else false)
        else
            other.segments == null;
        return segments_eql and
            self.action == other.action and
            std.meta.eql(self.table, other.table) and
            std.meta.eql(self.vrf_table, other.vrf_table) and
            std.meta.eql(self.nh4, other.nh4) and
            std.meta.eql(self.nh6, other.nh6) and
            std.meta.eql(self.iif, other.iif) and
            std.meta.eql(self.oif, other.oif) and
            optProgEql(self.bpf, other.bpf) and
            (self.counters == null) == (other.counters == null) and
            std.meta.eql(self.flavors, other.flavors);
    }

    // Prints like `action End.X nh6 fc00:a000::11`.
    pub fn format(self: Seg6LocalEncap, writer: anytype) !void {
        try writer.print("action {s}", .{seg6LocalActionString(self.action)});
        if (self.table) |table| try writer.print(" table {d}", .{table});
        if (self.vrf_table) |table| try writer.print(" vrftable {d}", .{table});
        if (self.nh4) |nh4| {
            try writer.writeAll(" nh4 ");
            try (nl.Address{ .v4 = nh4 }).format(writer);
        }
        if (self.nh6) |nh6| {
            try writer.writeAll(" nh6 ");
            try (nl.Address{ .v6 = nh6 }).format(writer);
        }
        if (self.iif) |iif| try writer.print(" iif {d}", .{iif});
        if (self.oif) |oif| try writer.print(" oif {d}", .{oif});
        if (self.segments) |segments| {
            try writer.writeAll(" ");
            try segments.format(writer);
        }
        if (self.bpf) |prog| try writer.print(" bpf {s}[{d}]", .{ prog.getName(), prog.fd });
        if (self.counters) |c| {
            try writer.print(" packets {d} bytes {d} errors {d}", .{ c.packets, c.bytes, c.errors });
        }
        if (self.flavors) |f| try writer.print(" flavors 0x{x}", .{f.operations});
    }
};

fn putU64(w: *AttrWriter, attr_type: u16, value: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, native_endian);
    w.put(attr_type, &buf);
}

pub fn encodeSeg6LocalEncap(w: *AttrWriter, encap: *const Seg6LocalEncap) EncodeError!void {
    w.put(SEG6_LOCAL_ACTION, &nl.uint32Attr(encap.action));
    if (encap.segments) |segments| {
        var srh_buf: [srh_header_len + max_seg6_segments * 16]u8 = undefined;
        w.put(SEG6_LOCAL_SRH, try encodeSrh(&srh_buf, &segments));
    }
    if (encap.table) |table| w.put(SEG6_LOCAL_TABLE, &nl.uint32Attr(table));
    if (encap.vrf_table) |table| w.put(SEG6_LOCAL_VRFTABLE, &nl.uint32Attr(table));
    if (encap.nh4) |nh4| w.put(SEG6_LOCAL_NH4, &nh4);
    if (encap.nh6) |nh6| w.put(SEG6_LOCAL_NH6, &nh6);
    if (encap.iif) |iif| w.put(SEG6_LOCAL_IIF, &nl.uint32Attr(iif));
    if (encap.oif) |oif| w.put(SEG6_LOCAL_OIF, &nl.uint32Attr(oif));
    if (encap.bpf) |prog| encodeBpfProg(w, SEG6_LOCAL_BPF, &prog);
    if (encap.counters != null) {
        // The kernel wants all three counters named and starts them at zero.
        const start = w.begin(SEG6_LOCAL_COUNTERS | nl.NLA_F_NESTED);
        putU64(w, SEG6_LOCAL_CNT_PACKETS, 0);
        putU64(w, SEG6_LOCAL_CNT_BYTES, 0);
        putU64(w, SEG6_LOCAL_CNT_ERRORS, 0);
        w.end(start);
    }
    if (encap.flavors) |flavors| {
        const start = w.begin(SEG6_LOCAL_FLAVORS | nl.NLA_F_NESTED);
        w.put(SEG6_LOCAL_FLV_OPERATION, &nl.uint32Attr(flavors.operations));
        if (flavors.lcblock_bits) |bits| w.put(SEG6_LOCAL_FLV_LCBLOCK_BITS, &.{bits});
        if (flavors.lcnode_fn_bits) |bits| w.put(SEG6_LOCAL_FLV_LCNODE_FN_BITS, &.{bits});
        w.end(start);
    }
}

fn readU32Attr(data: []const u8) DecodeError!u32 {
    if (data.len < 4) return error.InvalidEncap;
    return nl.readUint32(data);
}

fn readU64Attr(data: []const u8) DecodeError!u64 {
    if (data.len < 8) return error.InvalidEncap;
    return std.mem.readInt(u64, data[0..8], native_endian);
}

pub fn decodeSeg6LocalEncap(data: []const u8) DecodeError!Seg6LocalEncap {
    var encap = Seg6LocalEncap{};
    var have_action = false;
    var iter = nl.parseAttrs(data);
    while (iter.next()) |attr| {
        const d = attr.data;
        switch (attr.type_) {
            SEG6_LOCAL_ACTION => {
                encap.action = try readU32Attr(d);
                have_action = true;
            },
            SEG6_LOCAL_SRH => encap.segments = try decodeSrh(d),
            SEG6_LOCAL_TABLE => encap.table = try readU32Attr(d),
            SEG6_LOCAL_VRFTABLE => encap.vrf_table = try readU32Attr(d),
            SEG6_LOCAL_NH4 => {
                if (d.len < 4) return error.InvalidEncap;
                encap.nh4 = d[0..4].*;
            },
            SEG6_LOCAL_NH6 => {
                if (d.len < 16) return error.InvalidEncap;
                encap.nh6 = d[0..16].*;
            },
            SEG6_LOCAL_IIF => encap.iif = try readU32Attr(d),
            SEG6_LOCAL_OIF => encap.oif = try readU32Attr(d),
            SEG6_LOCAL_BPF => encap.bpf = try decodeBpfProg(d),
            SEG6_LOCAL_COUNTERS => {
                var counters = Seg6LocalCounters{};
                var nested = nl.parseAttrs(d);
                while (nested.next()) |c| {
                    switch (c.type_) {
                        SEG6_LOCAL_CNT_PACKETS => counters.packets = try readU64Attr(c.data),
                        SEG6_LOCAL_CNT_BYTES => counters.bytes = try readU64Attr(c.data),
                        SEG6_LOCAL_CNT_ERRORS => counters.errors = try readU64Attr(c.data),
                        else => {},
                    }
                }
                encap.counters = counters;
            },
            SEG6_LOCAL_FLAVORS => {
                var flavors = Seg6LocalFlavors{};
                var nested = nl.parseAttrs(d);
                while (nested.next()) |f| {
                    switch (f.type_) {
                        SEG6_LOCAL_FLV_OPERATION => flavors.operations = try readU32Attr(f.data),
                        SEG6_LOCAL_FLV_LCBLOCK_BITS => {
                            if (f.data.len < 1) return error.InvalidEncap;
                            flavors.lcblock_bits = f.data[0];
                        },
                        SEG6_LOCAL_FLV_LCNODE_FN_BITS => {
                            if (f.data.len < 1) return error.InvalidEncap;
                            flavors.lcnode_fn_bits = f.data[0];
                        },
                        else => {},
                    }
                }
                encap.flavors = flavors;
            },
            else => {},
        }
    }
    if (!have_action) return error.InvalidEncap;
    return encap;
}

// Encap is the lightweight tunnel encapsulation of a route or of one
// nexthop of a multipath route.
pub const Encap = union(enum) {
    mpls: MplsEncap,
    ip: IpEncap,
    ip6: types.Ip6tnlEncap,
    seg6: Seg6Encap,
    seg6_local: Seg6LocalEncap,
    bpf: BpfEncap,
    // An encapsulation reported by the kernel that is not decoded: one of
    // an unsupported type (the value is its LWTUNNEL_ENCAP_* number), a
    // malformed one, or one too large for the inline capacities. It cannot
    // be sent.
    unknown: u16,

    // The LWTUNNEL_ENCAP_* value sent as RTA_ENCAP_TYPE.
    pub fn encapType(self: *const Encap) u16 {
        return switch (self.*) {
            .mpls => nl.LWTUNNEL_ENCAP_MPLS,
            .ip => nl.LWTUNNEL_ENCAP_IP,
            .ip6 => nl.LWTUNNEL_ENCAP_IP6,
            .seg6 => nl.LWTUNNEL_ENCAP_SEG6,
            .seg6_local => LWTUNNEL_ENCAP_SEG6_LOCAL,
            .bpf => nl.LWTUNNEL_ENCAP_BPF,
            .unknown => |t| t,
        };
    }

    pub fn eql(self: *const Encap, other: *const Encap) bool {
        if (std.meta.activeTag(self.*) != std.meta.activeTag(other.*)) return false;
        return switch (self.*) {
            .mpls => |*a| a.eql(&other.mpls),
            .ip => |*a| a.eql(&other.ip),
            .ip6 => |*a| ip6tnlEql(a, &other.ip6),
            .seg6 => |*a| a.eql(&other.seg6),
            .seg6_local => |*a| a.eql(&other.seg6_local),
            .bpf => |*a| a.eql(&other.bpf),
            .unknown => |t| t == other.unknown,
        };
    }

    pub fn format(self: Encap, writer: anytype) !void {
        switch (self) {
            .mpls => |e| try e.format(writer),
            .ip => |e| try e.format(writer),
            .ip6 => |*e| try formatIp6tnl(e, writer),
            .seg6 => |e| try e.format(writer),
            .seg6_local => |e| try e.format(writer),
            .bpf => |e| try e.format(writer),
            .unknown => |t| try writer.print("type {d}", .{t}),
        }
    }
};

pub fn optEncapEql(a: ?Encap, b: ?Encap) bool {
    const x = a orelse return b == null;
    const y = b orelse return false;
    return x.eql(&y);
}

pub fn optMplsStackEql(a: ?MplsStack, b: ?MplsStack) bool {
    const x = a orelse return b == null;
    const y = b orelse return false;
    return x.eql(&y);
}

// Write the payload of RTA_ENCAP for `encap`.
pub fn encodeEncap(w: *AttrWriter, encap: *const Encap) EncodeError!void {
    switch (encap.*) {
        .mpls => |*e| try encodeMplsEncap(w, e),
        .ip => |*e| encodeIpEncap(w, e),
        .ip6 => |*e| encodeIp6tnlEncap(w, e),
        .seg6 => |*e| try encodeSeg6Encap(w, e),
        .seg6_local => |*e| try encodeSeg6LocalEncap(w, e),
        .bpf => |*e| try encodeBpfEncap(w, e),
        .unknown => return error.InvalidEncap,
    }
}

// Decode the payload of RTA_ENCAP given the value of RTA_ENCAP_TYPE. A type
// this library does not know decodes to `.unknown`.
pub fn decodeEncap(encap_type: u16, data: []const u8) DecodeError!Encap {
    return switch (encap_type) {
        nl.LWTUNNEL_ENCAP_MPLS => .{ .mpls = try decodeMplsEncap(data) },
        nl.LWTUNNEL_ENCAP_IP => .{ .ip = decodeIpEncap(data) },
        nl.LWTUNNEL_ENCAP_IP6 => .{ .ip6 = decodeIp6tnlEncap(data) },
        nl.LWTUNNEL_ENCAP_SEG6 => .{ .seg6 = try decodeSeg6Encap(data) },
        LWTUNNEL_ENCAP_SEG6_LOCAL => .{ .seg6_local = try decodeSeg6LocalEncap(data) },
        nl.LWTUNNEL_ENCAP_BPF => .{ .bpf = try decodeBpfEncap(data) },
        else => .{ .unknown = encap_type },
    };
}
