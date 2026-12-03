/**
 * Copyright 2023-2025 Edgecom LLC
 * SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
 * SPDX-FileCopyrightText: 2026 TOSSI Foundation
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
#include "xdp/sizing.h"

/* urr_info.flags bits (datapath sets, userspace consumes) */
#define URR_FLAG_VOLTH_REACHED 0x1 /* total volume >= vol_threshold */
#define URR_FLAG_QUOTA_REACHED 0x2 /* total volume >= vol_quota (enforce drop) */

struct urr_info {
    __u64 ul;
    __u64 dl;
    __u64 ul_pkts;
    __u64 dl_pkts;
    __u64 vol_threshold; /* total-volume reporting threshold; 0 = disabled */
    __u64 vol_quota;     /* total-volume quota; 0 = disabled            */
    __u32 flags;         /* URR_FLAG_* set by the datapath              */
    __u32 _pad;
};


/* URR ID -> URR */
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct urr_info);
    __uint(max_entries, URR_MAP_SIZE);
} urr_map SEC(".maps");


/* URR id 0 is the "no URR" sentinel: a PDR that references no URR leaves
 * urr1_id/urr2_id at 0, and the id allocator never hands out 0 to a real URR
 * (see NewIdTrackerReservingZero). Slot 0 therefore never belongs to a session,
 * so the datapath must treat id 0 as a no-op — otherwise all no-URR traffic
 * would be metered into (and dropped by the quota of) the shared slot 0. */

/* Returns 1 if this URR has reached its volume quota and traffic must be
 * dropped. The sentinel id 0 (no URR) never exhausts. */
static __always_inline int urr_quota_exhausted(__u32 urr_id)
{
    if (urr_id == 0)
        return 0;
    struct urr_info *urr = bpf_map_lookup_elem(&urr_map, &urr_id);
    if (urr && (urr->flags & URR_FLAG_QUOTA_REACHED))
        return 1;
    return 0;
}

static __always_inline void update_urr(__u32 urr_id, __u64 uplink_bytes, __u64 downlink_bytes)
{
    if (urr_id == 0) /* no URR referenced -> nothing to measure */
        return;
    struct urr_info *urr = bpf_map_lookup_elem(&urr_map, &urr_id);
    if (urr) {
        urr->ul += uplink_bytes;
        urr->dl += downlink_bytes;
        /* Count packets as well as bytes (TS 29.244 Measurement of Number of Packets).
         * update_urr() is called once per forwarded packet with the size in exactly one
         * direction, so a non-zero byte count marks one packet in that direction. */
        if (uplink_bytes)
            urr->ul_pkts += 1;
        if (downlink_bytes)
            urr->dl_pkts += 1;

        /* Threshold / quota detection. The datapath only sets flags; userspace polls
         * them, emits the PFCP Session Report, and (for quota) enforcement is the drop
         * done by urr_quota_exhausted() on subsequent packets. */
        __u64 total = urr->ul + urr->dl;
        if (urr->vol_threshold && total >= urr->vol_threshold)
            urr->flags |= URR_FLAG_VOLTH_REACHED;
        if (urr->vol_quota && total >= urr->vol_quota)
            urr->flags |= URR_FLAG_QUOTA_REACHED;

        upf_printk("upf: urr:%u uplink:%u downlink:%u", urr_id, urr->ul, urr->dl);
    }
}
