// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/common.h>
#include <common/connection_info.h>
#include <common/pin_internal.h>

#include <gotracer/go_dns.h>

_Static_assert(k_go_dns_tcp_max_len == k_dns_max_len,
               "k_go_dns_tcp_max_len must match k_dns_max_len");

// Bound per-entry memory (~1 KiB each) while covering concurrent TCP DNS lookups.
enum { k_max_concurrent_go_dns_tcp = 1024 };

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, pid_connection_info_t); // unsorted client->server conn + pid
    __type(value, go_dns_tcp_state_t);
    __uint(max_entries, k_max_concurrent_go_dns_tcp);
    __uint(pinning, OBI_PIN_INTERNAL);
} go_dns_tcp_resp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, go_dns_tcp_state_t);
    __uint(max_entries, 1);
    __uint(pinning, OBI_PIN_INTERNAL);
} go_dns_tcp_scratch SEC(".maps");
