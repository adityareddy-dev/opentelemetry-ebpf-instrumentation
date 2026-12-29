// Copyright The OpenTelemetry Authors
// Copyright Grafana Labs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build obi_bpf_ignore

#include <gotracer/jump_table_extra.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/utils.h>

#include <common/algorithm.h>
#include <common/common.h>
#include <common/connection_info.h>
#include <common/go_addr_key.h>
#include <common/http_types.h>
#include <common/lw_thread.h>
#include <common/preempt_guard.h>
#include <common/protocol_defs.h>
#include <common/tp_info.h>
#include <common/trace_helpers.h>

#include <gotracer/go_common.h>
#include <gotracer/go_dns.h>
#include <gotracer/go_net_common.h>
#include <gotracer/go_large_buffer.h>

#include <generictracer/k_tracer_defs.h>

#include <logger/bpf_dbg.h>

#include <maps/outgoing_trace_map.h>

#include <gotracer/types/net_args.h>
#include <gotracer/types/nethttp.h>

#include <gotracer/maps/go_dns_tcp.h>
#include <gotracer/maps/go_persist_conn.h>
#include <gotracer/maps/nethttp.h>
#include <gotracer/maps/ongoing_fd_reads.h>
#include <gotracer/maps/ongoing_large_buffers.h>
#include <gotracer/maps/ongoing_ssl_ops.h>

#include <pid/pid_helpers.h>

#include <shared/obi_ctx.h>

static __always_inline void populate_go_dns_event(dns_req_t *req,
                                                  void *goroutine_addr,
                                                  const connection_info_t *conn,
                                                  u32 wire_len,
                                                  u16 id,
                                                  enum dns_qr_type direction) {
    req->len = wire_len; // Preserve the message length so userspace can detect a clipped capture.
    req->flags = k_event_type_dns_request;
    req->dns_q = direction;
    req->go_resolver = 1;
    req->id = id;
    req->conn = *conn;
    sort_connection_info(&req->conn);
    task_pid(&req->pid);
    req->parent_status = client_trace_parent(goroutine_addr, &req->tp);
}

static __always_inline void go_dns_tcp_begin(const pid_connection_info_t *p_conn) {
    go_dns_tcp_state_t *state = bpf_map_lookup_elem(&go_dns_tcp_resp, p_conn);
    if (state) {
        go_dns_tcp_reset(state);
        return;
    }
    const u32 zero = 0;
    state = bpf_map_lookup_elem(&go_dns_tcp_scratch, &zero);
    if (!state) {
        return;
    }
    go_dns_tcp_reset(state);
    bpf_map_update_elem(&go_dns_tcp_resp, p_conn, state, BPF_ANY);
}

static __always_inline bool handle_go_dns_tcp_resp(void *goroutine_addr,
                                                   const pid_connection_info_t *p_conn,
                                                   const void *buf,
                                                   u32 len) {
    if (!is_dns_port(p_conn->conn.d_port)) {
        return false;
    }
    go_dns_tcp_state_t *state = bpf_map_lookup_elem(&go_dns_tcp_resp, p_conn);
    if (!state) {
        return false;
    }

    struct dnshdr hdr;
    const enum go_dns_tcp_result res = go_dns_tcp_consume(state, buf, len, &hdr);
    if (res == k_go_dns_tcp_pending) {
        return true;
    }
    if (res == k_go_dns_tcp_drop) {
        bpf_map_delete_elem(&go_dns_tcp_resp, p_conn);
        return true;
    }

    dns_req_t *req = events_ringbuf_reserve(sizeof(dns_req_t), 0);
    if (!req) {
        bpf_map_delete_elem(&go_dns_tcp_resp, p_conn);
        return true;
    }

    bpf_memset(req->buf, 0, sizeof(req->buf));
    const u32 wire_len = state->expected_len;
    u32 copy_len = wire_len;
    bpf_clamp_umax(copy_len, k_dns_max_len);
    if (bpf_probe_read_kernel(req->buf, copy_len, state->buf)) {
        bpf_ringbuf_discard(req, 0);
        bpf_map_delete_elem(&go_dns_tcp_resp, p_conn);
        return true;
    }
    populate_go_dns_event(
        req, goroutine_addr, &p_conn->conn, wire_len, bpf_ntohs(hdr.id), k_dns_qr_resp);
    bpf_ringbuf_submit(req, get_flags());
    bpf_map_delete_elem(&go_dns_tcp_resp, p_conn);
    return true;
}

// The Go resolver writes and reads connected sockets through netFD. The Go
// tracer already has the peer and the goroutine here, without a sock_pids entry.
static __always_inline bool handle_go_dns(void *goroutine_addr,
                                          const pid_connection_info_t *p_conn,
                                          const void *buf,
                                          u32 len,
                                          enum dns_qr_type direction) {
    if (direction == k_dns_qr_resp && handle_go_dns_tcp_resp(goroutine_addr, p_conn, buf, len)) {
        return true;
    }

    struct dnshdr hdr;
    const int offset = go_dns_offset(&p_conn->conn, buf, len, direction, &hdr);
    if (offset < 0) {
        return false;
    }

    if (direction == k_dns_qr_query && offset == sizeof(u16)) {
        go_dns_tcp_begin(p_conn);
    }

    dns_req_t *req = events_ringbuf_reserve(sizeof(dns_req_t), 0);
    if (!req) {
        return true;
    }

    bpf_memset(req->buf, 0, sizeof(req->buf));
    len -= offset;
    const u32 wire_len = len;
    bpf_clamp_umax(len, k_dns_max_len);
    if (bpf_probe_read_user(req->buf, len, (const u8 *)buf + offset)) {
        bpf_ringbuf_discard(req, 0);
        return true;
    }
    populate_go_dns_event(
        req, goroutine_addr, &p_conn->conn, wire_len, bpf_ntohs(hdr.id), direction);
    bpf_ringbuf_submit(req, get_flags());
    return true;
}

SEC("uprobe/netFdRead")
int GUARDED_PROG(obi_uprobe_netFdRead, struct pt_regs *, ctx) {
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk(
        "=== uprobe/netFdRead goroutine_addr=%lx, fd=%llx ===", goroutine_addr, GO_PARAM1(ctx));

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    void *fd_ptr = GO_PARAM1(ctx);

    connection_info_t *conn = already_handled_goroutine(ctx, &g_key, fd_ptr);
    if (conn) {
        if (!http_large_buffers_enabled()) {
            return 0;
        }

        void *byte_addr = GO_PARAM2(ctx);

        // We register the read, but mark it as skipped for sending events,
        // so that we can pick up the Go large buffers.
        net_args_t net_args = {.byte_ptr = (u64)byte_addr, .skip = 1, .p_conn.conn = *conn};

        bpf_map_update_elem(&ongoing_fd_reads, &g_key, &net_args, BPF_ANY);
        return 0;
    }

    net_args_t *ssl = bpf_map_lookup_elem(&ongoing_ssl_ops, &g_key);
    if (ssl) {
        bpf_dbg_printk("ssl read, not processing buffer");
        return 0;
    }

    preempt_guarded_tail_call(ctx, &jump_table, k_tail_continue_netfd_read);
    return 0;
}

// k_tail_continue_netfd_read: reached only through the jump table, so it must
// keep the attach type of the programs that share it. A "uprobe/" section here
// would be attached as a uprobe_multi link and the kernel would then reject the
// tail call into it
SEC("kprobe")
int GUARDED_PROG(obi_continue_netfd_read, struct pt_regs *, ctx) {
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("=== uprobe/netFdRead_cont goroutine_addr=%lx ===", goroutine_addr);

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    const u64 id = bpf_get_current_pid_tgid();

    void *fd_ptr = GO_PARAM1(ctx);
    void *byte_addr = GO_PARAM2(ctx);
    net_args_t net_args = {
        .byte_ptr = (u64)byte_addr,
        .skip = 0,
    };

    if (!get_conn_info_from_fd(ctx, fd_ptr, &net_args.p_conn.conn, false)) {
        return 0;
    }

    net_args.p_conn.pid = pid_from_pid_tgid(id);

    dbg_print_http_connection_info(&net_args.p_conn.conn);

    pid_connection_info_t p_conn = net_args.p_conn;

    sort_connection_info(&p_conn.conn);

    if (already_handled_request_sorted(&p_conn.conn)) {
        cleanup_duplicate_generic_events_sorted(&p_conn);
        if (!http_large_buffers_enabled()) {
            return 0;
        }
        // mark the event as skipped, rather than returning 0 here,
        // so the ret probe can capture large buffers if needed.
        net_args.skip = 1;
        bpf_d_printk("skipping");
    }

    bpf_map_update_elem(&ongoing_fd_reads, &g_key, &net_args, BPF_ANY);

    return 0;
}

SEC("uprobe/netFdReadRet")
int GUARDED_PROG(obi_uprobe_netFdReadRet, struct pt_regs *, ctx) {
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("=== uprobe/proc netFD read returns goroutine=%lx ===", goroutine_addr);

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    s64 len = (s64)GO_PARAM1(ctx);

    net_args_t *net_ptr = bpf_map_lookup_elem(&ongoing_fd_reads, &g_key);
    if (net_ptr) {
        claim_read_handled_since_entry(net_ptr);
    }

    if (!net_ptr || !net_ptr->byte_ptr || net_ptr->skip) {
        if (!http_large_buffer_skip(len) && net_ptr && net_ptr->byte_ptr) {
            send_http_large_buffers_if_needed(
                &g_key, &net_ptr->p_conn.conn, (void *)net_ptr->byte_ptr, len, TCP_RECV);
        }

        bpf_map_delete_elem(&ongoing_fd_reads, &g_key);
        return 0;
    }

    void *buf = (void *)net_ptr->byte_ptr;

    bpf_dbg_printk("buf=%llx, len=%lld", (unsigned long long)buf, (long long)len);
    if (buf && len > 0) {
        const int bytes_len = (int)min((s64)__INT_MAX__, len);

        dbg_print_http_connection_info(&net_ptr->p_conn.conn);

        u16 orig_dport = net_ptr->p_conn.conn.d_port;
        if (handle_go_dns(goroutine_addr, &net_ptr->p_conn, buf, bytes_len, k_dns_qr_resp)) {
            bpf_map_delete_elem(&ongoing_fd_reads, &g_key);
            return 0;
        }
        sort_connection_info(&net_ptr->p_conn.conn);

        dbg_print_http_connection_info(&net_ptr->p_conn.conn);

        bpf_map_delete_elem(&ongoing_fd_reads, &g_key);
        // doesn't return
        handle_light_weight_thread_buf(ctx,
                                       (lw_thread_t)goroutine_addr,
                                       (protocol_selector_t){.http = 1, .http2 = 0, .tcp = 1},
                                       &net_ptr->p_conn,
                                       buf,
                                       bytes_len,
                                       NO_SSL,
                                       TCP_RECV,
                                       orig_dport);
    }

    bpf_map_delete_elem(&ongoing_fd_reads, &g_key);

    return 0;
}

SEC("uprobe/netFdWrite")
int GUARDED_PROG(obi_uprobe_netFdWrite, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("=== uprobe/proc netFD write goroutine=%lx, fd_ptr=%llx ===",
                   goroutine_addr,
                   GO_PARAM1(ctx));

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    net_args_t *ssl = bpf_map_lookup_elem(&ongoing_ssl_ops, &g_key);
    if (ssl) {
        bpf_dbg_printk("ssl write, not processing buffer");
        return 0;
    }

    void *fd_ptr = GO_PARAM1(ctx);
    u8 *buf = GO_PARAM2(ctx);
    s64 len = (s64)GO_PARAM3(ctx);
    if (buf && len > 0) {
        const int bytes_len = (int)min((s64)__INT_MAX__, len);
        pid_connection_info_t p_conn = {0};

        if (!get_conn_info_from_fd(ctx, fd_ptr, &p_conn.conn, false)) {
            return 0;
        }

        p_conn.pid = pid_from_pid_tgid(id);

        if (handle_go_dns(goroutine_addr, &p_conn, buf, bytes_len, k_dns_qr_query)) {
            return 0;
        }

        // an http client request being written: hand the connection to the request
        // goroutine and claim it, so this write is not reported a second time
        persist_conn_publish(&g_key, &p_conn.conn);

        u16 orig_dport = p_conn.conn.d_port;
        sort_connection_info(&p_conn.conn);

        dbg_print_http_connection_info(&p_conn.conn);

        if (already_handled_request_sorted(&p_conn.conn)) {
            cleanup_duplicate_generic_events_sorted(&p_conn);

            if (!http_large_buffer_skip(len)) {
                send_http_large_buffers_if_needed(&g_key, &p_conn.conn, (void *)buf, len, TCP_SEND);
            }
            return 0;
        }

        // doesn't return
        handle_light_weight_thread_buf(ctx,
                                       (lw_thread_t)goroutine_addr,
                                       (protocol_selector_t){.http = 1, .http2 = 0, .tcp = 1},
                                       &p_conn,
                                       buf,
                                       bytes_len,
                                       NO_SSL,
                                       TCP_SEND,
                                       orig_dport);
    }

    return 0;
}

SEC("uprobe/netFdClose")
int GUARDED_PROG(obi_uprobe_netFdClose, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/proc netFD close goroutine=%lx ===", GOROUTINE_PTR(ctx));

    void *fd_ptr = GO_PARAM1(ctx);

    if (!fd_ptr) {
        return 0;
    }

    go_large_buffer_key_t key = {
        .stream_id = 0, // HTTP/1 state
    };

    // HTTP2 will remain in the LRU map and get kicked out, the connection + streamId will
    // not repeat and if it does we clean-up on new connection + stream setup_http2_client_conn.

    if (!get_conn_info_from_fd(ctx, fd_ptr, &key.conn, false)) {
        return 0;
    }

    if (is_dns_port(key.conn.d_port)) {
        pid_connection_info_t dns_p_conn = {
            .conn = key.conn,
            .pid = pid_from_pid_tgid(bpf_get_current_pid_tgid()),
        };
        bpf_map_delete_elem(&go_dns_tcp_resp, &dns_p_conn);
    }

    sort_connection_info(&key.conn);

    bpf_map_delete_elem(&ongoing_large_buffers, &key);

    dbg_print_http_connection_info(&key.conn);

    remove_go_handled_connection(&key.conn);

    return 0;
}
