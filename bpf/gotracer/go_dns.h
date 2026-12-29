// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/utils.h>

#include <common/connection_info.h>
#include <common/dns.h>

enum : u32 {
    k_go_dns_tcp_max_len = 512, // must match k_dns_max_len and be a power of 2
};

typedef struct go_dns_tcp_state {
    u32 expected_len;
    u32 received_len;
    u8 prefix_len;
    u8 prefix_hi;
    u8 _pad[6];
    // Twice the capture bound lets the BPF verifier prove buf + dst_off + copy
    // stays inside the map value when dst_off < 512 and copy <= 512. Runtime
    // clamping writes only within the first k_go_dns_tcp_max_len bytes.
    u8 buf[k_go_dns_tcp_max_len * 2];
} go_dns_tcp_state_t;

enum go_dns_tcp_result : u8 {
    k_go_dns_tcp_pending = 0,
    k_go_dns_tcp_complete = 1,
    k_go_dns_tcp_drop = 2,
};

static __always_inline bool
go_dns_header(const struct dnshdr *hdr, u32 len, enum dns_qr_type direction, bool mdns) {
    const u16 flags = bpf_ntohs(hdr->flags);
    return dns_qr(flags) == direction && dns_header_is_plausible(hdr, flags, len, mdns);
}

static __always_inline void go_dns_tcp_reset(go_dns_tcp_state_t *state) {
    state->expected_len = 0;
    state->received_len = 0;
    state->prefix_len = 0;
    state->prefix_hi = 0;
}

// Reassemble a length-prefixed TCP DNS response across arbitrary netFD.Read
// chunks, keeping only the first k_go_dns_tcp_max_len payload bytes while
// tracking received_len up to expected_len so completion uses the final read.
static __always_inline enum go_dns_tcp_result
go_dns_tcp_consume(go_dns_tcp_state_t *state, const void *buf, u32 len, struct dnshdr *hdr) {
    u32 pos = 0;
    if (state->prefix_len < sizeof(u16)) {
        u8 prefix[2] = {0};
        const u32 need = sizeof(u16) - state->prefix_len;
        u32 take = len;
        if (take > need) {
            take = need;
        }
        bpf_clamp_umax(take, sizeof(u16));
        if (take == 0) {
            return k_go_dns_tcp_pending;
        }
        if (bpf_probe_read_user(prefix, take, buf)) {
            return k_go_dns_tcp_drop;
        }
        if (state->prefix_len == 0) {
            if (take == 1) {
                state->prefix_hi = prefix[0];
                state->prefix_len = 1;
                return k_go_dns_tcp_pending;
            }
            state->expected_len = ((u32)prefix[0] << 8) | prefix[1];
        } else {
            state->expected_len = ((u32)state->prefix_hi << 8) | prefix[0];
        }
        state->prefix_len = sizeof(u16);
        pos = take;
    }

    if (state->expected_len == 0 || state->received_len >= state->expected_len) {
        return k_go_dns_tcp_drop;
    }

    u32 payload_len = len - pos;
    const u32 remaining = state->expected_len - state->received_len;
    if (payload_len > remaining) {
        payload_len = remaining;
    }

    u32 dst_off = state->received_len;
    if (payload_len > 0 && dst_off < k_go_dns_tcp_max_len) {
        const u32 space = k_go_dns_tcp_max_len - dst_off;
        u32 copy = payload_len;
        if (copy > space) {
            copy = space;
        }
        // Re-assert independent bounds for the BPF verifier.
        dst_off &= (k_go_dns_tcp_max_len - 1);
        bpf_clamp_umax(copy, k_go_dns_tcp_max_len);
        if (copy > 0 && bpf_probe_read_user(state->buf + dst_off, copy, (const u8 *)buf + pos)) {
            return k_go_dns_tcp_drop;
        }
    }

    state->received_len += payload_len;
    if (state->received_len < state->expected_len) {
        return k_go_dns_tcp_pending;
    }

    if (state->expected_len < sizeof(*hdr)) {
        return k_go_dns_tcp_drop;
    }
    __builtin_memcpy(hdr, state->buf, sizeof(*hdr));
    if (!go_dns_header(hdr, state->expected_len, k_dns_qr_resp, false)) {
        return k_go_dns_tcp_drop;
    }
    return k_go_dns_tcp_complete;
}

// net.dnsPacketRoundTrip reads and writes whole messages. On TCP,
// net.dnsStreamRoundTrip writes a length-prefixed query but reads the
// length separately. Check the unframed message first: a UDP transaction
// ID can itself equal the number of bytes after it.
static __always_inline int go_dns_offset(const connection_info_t *conn,
                                         const void *buf,
                                         u32 len,
                                         enum dns_qr_type direction,
                                         struct dnshdr *hdr) {
    if (!is_dns_port(conn->d_port) || len < sizeof(*hdr) ||
        bpf_probe_read_user(hdr, sizeof(*hdr), buf)) {
        return -1;
    }
    const bool mdns = is_mdns_port(conn->d_port) && is_mdns_port(conn->s_port);
    if (go_dns_header(hdr, len, direction, mdns)) {
        return 0;
    }

    const u32 prefix = sizeof(u16);
    if (direction == k_dns_qr_query && len >= prefix + sizeof(*hdr) &&
        bpf_ntohs(hdr->id) == len - prefix &&
        !bpf_probe_read_user(hdr, sizeof(*hdr), (const u8 *)buf + prefix) &&
        go_dns_header(hdr, len - prefix, direction, false)) {
        return prefix;
    }
    return -1;
}
