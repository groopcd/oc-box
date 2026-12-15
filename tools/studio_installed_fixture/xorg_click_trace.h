/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Private AMD64 fixture map ABI. No X11 packet, pointer or fd in the result. */
#ifndef STUDIO_XORG_CLICK_TRACE_H
#define STUDIO_XORG_CLICK_TRACE_H

#include <linux/types.h>

struct click_config {
    __u64 expires_ns;
    __u64 nonce[2];
    __u32 server_pid;
    __u32 resource_base;
    __u32 client_index;
    __u32 xid;
    __u32 root;
    __s32 root_x, root_y, event_x, event_y; /* signed X11 FP1616 */
    __u32 xi_opcode, device, source;
};

struct click_event {
    __u64 observed_ns;
    __u32 ordinal, server_time, xid, root;
    __s32 root_x, root_y, event_x, event_y;
    __u16 sequence, device, source, kind;
};

struct click_snapshot {
    __u64 nonce[2];
    __u32 candidates, invalid, lost, committed;
    struct click_event events[2];
};

/* Kernel-only state: never read out through the snapshot map. */
struct click_recipient {
    __u64 client, os_private;
};

_Static_assert(sizeof(struct click_config) == 72, "config map ABI");
_Static_assert(sizeof(struct click_event) == 48, "event map ABI");
_Static_assert(sizeof(struct click_snapshot) == 128, "snapshot map ABI");

#endif
