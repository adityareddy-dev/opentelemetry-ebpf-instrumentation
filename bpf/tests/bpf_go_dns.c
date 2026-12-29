// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static int reads;

static long read_user(void *dst, u32 size, const void *src) {
    ++reads;
    if (!src) {
        return -1;
    }
    memcpy(dst, src, size);
    return 0;
}

#define bpf_probe_read_user read_user
#include <gotracer/go_dns.h>
#undef bpf_probe_read_user

static void fill_response(u8 *dst, u32 len, u16 id, u8 rcode, u16 ancount) {
    memset(dst, 0x5a, len);
    dst[0] = (u8)(id >> 8);
    dst[1] = (u8)id;
    dst[2] = 0x81;
    dst[3] = (u8)(0x80 | rcode);
    dst[4] = 0;
    dst[5] = 1; // qdcount = 1
    dst[6] = (u8)(ancount >> 8);
    dst[7] = (u8)ancount;
    dst[8] = 0;
    dst[9] = 0;
    dst[10] = 0;
    dst[11] = 0;
}

int main(void) {
    // A root A question. Its ID deliberately matches the remaining length.
    u8 query[] = {0, 15, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1};
    struct dnshdr hdr;
    connection_info_t conn = {.s_port = 43210, .d_port = 443};
    assert(go_dns_offset(&conn, query, sizeof(query), k_dns_qr_query, &hdr) == -1);
    assert(reads == 0);

    conn.d_port = 53;
    assert(go_dns_offset(&conn, query, 2, k_dns_qr_resp, &hdr) == -1);
    assert(reads == 0);
    assert(go_dns_offset(&conn, NULL, sizeof(query), k_dns_qr_query, &hdr) == -1);
    assert(go_dns_offset(&conn, query, sizeof(query), k_dns_qr_query, &hdr) == 0);
    assert(bpf_ntohs(hdr.id) == 15);
    assert(go_dns_offset(&conn, query, sizeof(query), k_dns_qr_resp, &hdr) == -1);

    u8 stream[2 + sizeof(query)] = {0, sizeof(query)};
    memcpy(stream + 2, query, sizeof(query));
    assert(go_dns_offset(&conn, stream, sizeof(stream), k_dns_qr_query, &hdr) == 2);
    assert(bpf_ntohs(hdr.id) == 15);
    assert(go_dns_offset(&conn, stream, sizeof(stream) - 1, k_dns_qr_query, &hdr) == -1);

    query[2] = 0x81;
    query[3] = 3; // NXDOMAIN
    assert(go_dns_offset(&conn, query, sizeof(query), k_dns_qr_resp, &hdr) == 0);
    assert(go_dns_offset(&conn, query, sizeof(query), k_dns_qr_query, &hdr) == -1);
    query[3] |= 0x40; // reserved bit
    assert(go_dns_offset(&conn, query, sizeof(query), k_dns_qr_resp, &hdr) == -1);

    // Split 1+1 length prefix and split >512B payload.
    go_dns_tcp_state_t state;
    memset(&state, 0xee, sizeof(state));
    go_dns_tcp_reset(&state);

    u8 resp[659];
    fill_response(resp, sizeof(resp), 0x1234, 0, 1);
    for (u32 i = 12; i < sizeof(resp); ++i) {
        resp[i] = (u8)(i & 0xff);
    }
    u8 prefix[2] = {(u8)(sizeof(resp) >> 8), (u8)(sizeof(resp) & 0xff)};
    assert(go_dns_tcp_consume(&state, prefix, 0, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, prefix, 1, &hdr) == k_go_dns_tcp_pending);
    assert(state.prefix_len == 1);
    assert(go_dns_tcp_consume(&state, prefix + 1, 1, &hdr) == k_go_dns_tcp_pending);
    assert(state.prefix_len == 2);
    assert(state.expected_len == sizeof(resp));
    assert(go_dns_tcp_consume(&state, resp, 200, &hdr) == k_go_dns_tcp_pending);
    assert(state.received_len == 200);
    assert(go_dns_tcp_consume(&state, resp + 200, sizeof(resp) - 200, &hdr) ==
           k_go_dns_tcp_complete);
    assert(bpf_ntohs(hdr.id) == 0x1234);
    assert(memcmp(state.buf, resp, k_go_dns_tcp_max_len) == 0);
    assert(state.buf[k_go_dns_tcp_max_len] == 0xee);

    // Combined prefix + first payload chunk (e.g. 202 + 459).
    go_dns_tcp_reset(&state);
    u8 combined[2 + sizeof(resp)];
    memcpy(combined, prefix, 2);
    memcpy(combined + 2, resp, sizeof(resp));
    assert(go_dns_tcp_consume(&state, combined, 202, &hdr) == k_go_dns_tcp_pending);
    assert(state.received_len == 200);
    assert(go_dns_tcp_consume(&state, combined + 202, sizeof(resp) - 200, &hdr) ==
           k_go_dns_tcp_complete);
    assert(memcmp(state.buf, resp, k_go_dns_tcp_max_len) == 0);

    // Small response split before the end of the header/question (57B: 2, 30, 27).
    go_dns_tcp_reset(&state);
    u8 small[57];
    fill_response(small, sizeof(small), 0x4242, 0, 1);
    u8 small_prefix[2] = {0, sizeof(small)};
    assert(go_dns_tcp_consume(&state, small_prefix, 2, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, small, 30, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, small + 30, 27, &hdr) == k_go_dns_tcp_complete);
    assert(bpf_ntohs(hdr.id) == 0x4242);
    assert(memcmp(state.buf, small, sizeof(small)) == 0);

    // Split straddling the 512-byte capture boundary (513B: 2, 511, 2).
    go_dns_tcp_reset(&state);
    u8 b513[513];
    fill_response(b513, sizeof(b513), 0x0513, 0, 1);
    b513[511] = 0xab;
    b513[512] = 0xcd;
    u8 p513[2] = {(u8)(sizeof(b513) >> 8), (u8)(sizeof(b513) & 0xff)};
    assert(go_dns_tcp_consume(&state, p513, 2, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, b513, 511, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, b513 + 511, 2, &hdr) == k_go_dns_tcp_complete);
    assert(state.buf[511] == 0xab);
    assert(state.buf[k_go_dns_tcp_max_len] == 0xee);

    // >MSS response (2000B: 2, 1460, 540): reads after 512B do not call read_user.
    go_dns_tcp_reset(&state);
    u8 huge[2000];
    fill_response(huge, sizeof(huge), 0x2000, 0, 1);
    huge[511] = 0x7f;
    u8 phuge[2] = {(u8)(sizeof(huge) >> 8), (u8)(sizeof(huge) & 0xff)};
    assert(go_dns_tcp_consume(&state, phuge, 2, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, huge, 1460, &hdr) == k_go_dns_tcp_pending);
    reads = 0;
    assert(go_dns_tcp_consume(&state, huge + 1460, 540, &hdr) == k_go_dns_tcp_complete);
    assert(reads == 0);
    assert(state.buf[511] == 0x7f);
    assert(state.expected_len == 2000);

    // Edge drops: zero length, short (<12B), implausible header, and NULL pointer.
    go_dns_tcp_reset(&state);
    u8 zero_prefix[2] = {0, 0};
    assert(go_dns_tcp_consume(&state, zero_prefix, 2, &hdr) == k_go_dns_tcp_drop);

    go_dns_tcp_reset(&state);
    u8 short_prefix[2] = {0, 5};
    u8 short_body[5] = {1, 2, 3, 4, 5};
    assert(go_dns_tcp_consume(&state, short_prefix, 2, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, short_body, 5, &hdr) == k_go_dns_tcp_drop);

    go_dns_tcp_reset(&state);
    u8 bad_resp[20];
    fill_response(bad_resp, sizeof(bad_resp), 0x9999, 0, 1);
    bad_resp[3] |= 0x40; // reserved Z bit
    u8 bad_prefix[2] = {0, sizeof(bad_resp)};
    assert(go_dns_tcp_consume(&state, bad_prefix, 2, &hdr) == k_go_dns_tcp_pending);
    assert(go_dns_tcp_consume(&state, bad_resp, sizeof(bad_resp), &hdr) == k_go_dns_tcp_drop);

    go_dns_tcp_reset(&state);
    assert(go_dns_tcp_consume(&state, NULL, 2, &hdr) == k_go_dns_tcp_drop);
    return 0;
}
