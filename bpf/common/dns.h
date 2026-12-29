// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_endian.h>

enum dns_qr_type : u8 { k_dns_qr_query = 0, k_dns_qr_resp = 1 };

// https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1
//
// 4.1.1. Header section format
//
// The header contains the following fields:
//
//                                     1  1  1  1  1  1
//       0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
//     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//     |                      ID                       |
//     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//     |QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   | <--- flags (1)
//     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//     |                    QDCOUNT                    |
//     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//     |                    ANCOUNT                    |
//     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//     |                    NSCOUNT                    |
//     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//     |                    ARCOUNT                    |
//     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

struct dnshdr {
    u16 id;

    u16 flags; // flags (1) in network byte order

    u16 qdcount; // number of question entries
    u16 ancount; // number of answer entries
    u16 nscount; // number of authority records
    u16 arcount; // number of additional records
};

static __always_inline u8 dns_qr(u16 f) {
    return (f >> 15) & 0x1;
}

static __always_inline u8 dns_opcode(u16 f) {
    return (f >> 11) & 0xF;
}

static __always_inline u8 dns_aa(u16 f) {
    return (f >> 10) & 0x1;
}

static __always_inline u8 dns_tc(u16 f) {
    return (f >> 9) & 0x1;
}

static __always_inline u8 dns_rd(u16 f) {
    return (f >> 8) & 0x1;
}

static __always_inline u8 dns_ra(u16 f) {
    return (f >> 7) & 0x1;
}

// RFC 1035 reserved three bits here, but RFC 2535 reassigned the lower two to
// AD and CD, which DNSSEC-aware resolvers set on ordinary traffic. Only bit 6
// is still required to be zero, so only bit 6 may be used to reject a message.
static __always_inline u8 dns_z(u16 f) {
    return (f >> 6) & 0x1;
}

static __always_inline u8 dns_ad(u16 f) {
    return (f >> 5) & 0x1;
}

static __always_inline u8 dns_cd(u16 f) {
    return (f >> 4) & 0x1;
}

static __always_inline u8 dns_rcode(u16 f) {
    return f & 0xF;
}

enum : u16 { k_dns_port = 53, k_mdns_port = 5353 };

static __always_inline u8 is_mdns_port(u16 port) {
    return port == k_mdns_port;
}

static __always_inline u8 is_dns_port(u16 port) {
    return port == k_dns_port || is_mdns_port(port);
}

// Smallest encodings of a question and of a resource record: the root name
// (a single zero length octet), then the fixed fields of each.
enum : u32 {
    k_dns_min_question_bytes = 1 + 2 + 2,   // name, qtype, qclass
    k_dns_min_rr_bytes = 1 + 2 + 2 + 4 + 2, // name, type, class, ttl, rdlength
};

// Whether a datagram is structurally a DNS message. qr alone is one bit, so it
// says nothing: every payload of at least sizeof(struct dnshdr) has a valid qr,
// and the socket-identity tier hands this function payloads whose only other
// evidence is the socket they arrived on. These checks are what separates a DNS
// message from arbitrary bytes.
//
// Deliberately not checked: rcode, because NXDOMAIN and SERVFAIL are lookups
// worth reporting, and the AD and CD bits, which ordinary DNSSEC-aware
// resolvers set.
//
// mdns relaxes the counts a query may carry, because multicast DNS puts records
// in sections a unicast query leaves empty.
static __always_inline u8 dns_header_is_plausible(const struct dnshdr *hdr,
                                                  const u16 flags,
                                                  const u32 size,
                                                  const u8 mdns) {
    if (dns_opcode(flags) != 0) {
        return 0; // a lookup is a standard query; IQUERY, STATUS, NOTIFY and UPDATE are not
    }

    if (dns_z(flags) != 0) {
        return 0; // still reserved, so a set bit means this is not a DNS header
    }

    const u16 qdcount = bpf_ntohs(hdr->qdcount);
    const u16 ancount = bpf_ntohs(hdr->ancount);
    const u16 nscount = bpf_ntohs(hdr->nscount);
    const u16 arcount = bpf_ntohs(hdr->arcount);

    // A message describing no records at all carries no lookup, whichever
    // direction it travels in. An mDNS response may omit the question, so the
    // sections are counted together rather than separately.
    if (qdcount + ancount + nscount + arcount == 0) {
        return 0;
    }

    // A unicast query asks at least one question and answers none of them.
    // Multicast DNS is exempt on both halves: a query carries the answers it
    // already knows so that responders suppress them (RFC 6762 §7.1), and the
    // continuation packets holding the rest of that list have no question at
    // all (§7.2).
    if (dns_qr(flags) == k_dns_qr_query && !mdns && (qdcount == 0 || ancount != 0)) {
        return 0;
    }

    // A truncated message describes records that were never sent, so its counts
    // cannot be held against the bytes on hand.
    if (dns_tc(flags)) {
        return 1;
    }

    const u32 payload = size - sizeof(struct dnshdr);
    const u32 needed = ((u32)qdcount * k_dns_min_question_bytes) +
                       (((u32)ancount + nscount + arcount) * k_dns_min_rr_bytes);

    return needed <= payload;
}
