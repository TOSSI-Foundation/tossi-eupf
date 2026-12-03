// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

/**
 * Copyright 2023-2025 Edgecom LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>

#include "xdp/utils/trace.h"

/* Downlink Data Notification (buffering support, TS 29.244).
 *
 * eUPF's XDP fast path cannot hold packets. When a downlink FAR is marked BUFF
 * (the SMF does this while the UE is idle), the datapath emits the UE address on
 * this ring buffer and drops the packet; the Go control plane debounces these
 * events and sends a PFCP Session Report Request (Downlink Data Report) so the
 * SMF can page the UE. This mirrors the BESS UPF's notify-over-socket -> DDN
 * mechanism (pfcpiface/notifier.go); the difference is eUPF notifies + drops
 * rather than holding the packet in a userspace buffer (a later AF_XDP add-on).
 */

#define DL_NOTIFY_FAM_IP4 4
#define DL_NOTIFY_FAM_IP6 6

struct dl_notify_event {
    __u8 family;    /* DL_NOTIFY_FAM_IP4 / DL_NOTIFY_FAM_IP6 */
    __u8 _pad[3];
    __u8 ue_ip[16]; /* UE address (first 4 bytes used for IPv4) */
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 14); /* 16 KiB */
} dl_notify_ringbuf SEC(".maps");

static __always_inline void notify_dl_buffer_ip4(__u32 ue_ip4)
{
    struct dl_notify_event *e = bpf_ringbuf_reserve(&dl_notify_ringbuf, sizeof(*e), 0);
    if (!e)
        return; /* ring full: drop the notification, packet is dropped anyway */
    e->family = DL_NOTIFY_FAM_IP4;
    __builtin_memset(e->ue_ip, 0, sizeof(e->ue_ip));
    __builtin_memcpy(e->ue_ip, &ue_ip4, sizeof(ue_ip4));
    bpf_ringbuf_submit(e, 0);
    upf_printk("upf: [dl-buffer] notify DL data for buffered UE");
}

static __always_inline void notify_dl_buffer_ip6(const void *ue_ip6)
{
    struct dl_notify_event *e = bpf_ringbuf_reserve(&dl_notify_ringbuf, sizeof(*e), 0);
    if (!e)
        return;
    e->family = DL_NOTIFY_FAM_IP6;
    __builtin_memcpy(e->ue_ip, ue_ip6, sizeof(e->ue_ip));
    bpf_ringbuf_submit(e, 0);
    upf_printk("upf: [dl-buffer] notify DL data for buffered UE (v6)");
}
