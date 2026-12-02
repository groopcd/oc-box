/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * One synthetic primary click on signed Debian AMD64 Xorg. The loader must
 * verify the exact ELF and use one disabled, task-scoped, non-inheriting perf
 * uprobe at the non-swapped WriteEventsToClient -> WriteToClient CALL. There
 * is no perf sample/ring or trace output. Read click_result only after disable
 * and close; do not pin any of the maps. See xorg_click_trace.py for admission.
 */
#include "xorg_click_trace.h"

#ifndef STUDIO_XORG_CLICK_OFFLINE
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#endif

/* ClientRec and XI2 offsets below are for that exact, little-endian ELF.
 * The layout is verified with signed matching DWARF and disassembly. */
struct xi_header {
    __u8 type, extension;
    __u16 sequence;
    __u32 length;
    __u16 kind, device;
    __u32 time, detail, root, xid, child;
    __s32 root_x, root_y, event_x, event_y;
    __u16 buttons_len, valuators_len, source, pad;
    __u32 flags, modifiers[4], group;
};

struct xi_button {
    struct xi_header event;
    __u32 buttons[8], valuators[2];
};

_Static_assert(sizeof(struct xi_header) == 80, "Xorg XI2 header");
_Static_assert(sizeof(struct xi_button) == 120, "Xorg no-valuator XI2 button");
_Static_assert(__builtin_offsetof(struct xi_header, xid) == 24 &&
               __builtin_offsetof(struct xi_header, root_x) == 32 &&
               __builtin_offsetof(struct xi_header, buttons_len) == 48 &&
               __builtin_offsetof(struct xi_header, source) == 52 &&
               __builtin_offsetof(struct xi_header, flags) == 56,
               "signed XI2 field offsets");

/* Only called once at a time on the selected Xorg main thread. The two
 * snapshots are fixed slots: a third candidate saturates the count and
 * prevents success. Status-only failures never export another event. */
static __inline __attribute__((always_inline)) void
observe_click(const struct click_config *config, struct click_snapshot *snapshot,
              struct click_recipient *recipient, __u64 now, const char *client,
              __u32 size, const char *wire)
{
    __u32 base, sequence;
    __u16 index;
    __u8 flags;
    __u64 os_private;
    __u16 kind;
    __u8 prefix[2];
    struct xi_button button;

    if (now >= config->expires_ns)
        return;
    if (!client || bpf_probe_read_user(&base, sizeof(base), client + 48))
        goto unreadable;
    if (base != config->resource_base)
        return;
    if (size < 32 || !wire ||
        bpf_probe_read_user(prefix, sizeof(prefix), wire))
        goto unreadable;
    if ((prefix[0] & 0x7f) != 35 || prefix[1] != config->xi_opcode)
        return;
    if (bpf_probe_read_user(&kind, sizeof(kind), wire + 8))
        goto unreadable;
    if (kind != 4 && kind != 5)
        return; /* No raw input, keyboard, touch, motion or other payload. */

    __u32 ordinal = snapshot->candidates;
    if (ordinal >= 2) {
        snapshot->candidates = 3;
        return;
    }
    snapshot->candidates = ordinal + 1;
    if (prefix[0] != 35 || size != sizeof(button) ||
        kind != (ordinal == 0 ? 4 : 5))
        goto mismatch;
    if (bpf_probe_read_user(&button, sizeof(button), wire) ||
        bpf_probe_read_user(&os_private, sizeof(os_private), client + 8) ||
        bpf_probe_read_user(&index, sizeof(index), client + 52) ||
        bpf_probe_read_user(&flags, sizeof(flags), client + 56) ||
        bpf_probe_read_user(&sequence, sizeof(sequence), client + 76))
        goto unreadable;

    const struct xi_header *event = &button.event;
    if (event->type != 35 || event->extension != config->xi_opcode ||
        event->kind != kind || event->length != 22 ||
        event->buttons_len != 8 || event->valuators_len != 2 ||
        event->detail != 1 || event->child || event->flags ||
        event->device != config->device || event->source != config->source ||
        event->xid != config->xid || event->root != config->root ||
        event->root_x != config->root_x || event->root_y != config->root_y ||
        event->event_x != config->event_x || event->event_y != config->event_y ||
        event->modifiers[0] || event->modifiers[1] || event->modifiers[2] ||
        event->modifiers[3] || event->group ||
        (flags & 0x09) || !os_private || index != config->client_index ||
        event->sequence != (__u16)sequence)
        goto mismatch;
    /* Pre-event button state, XI2 button numbering (bit 1 is button 1).
     * A pure XTEST button has no valuator values or set valuator bits. */
    if (button.buttons[0] != (kind == 4 ? 0U : 2U) ||
        button.buttons[1] || button.buttons[2] || button.buttons[3] ||
        button.buttons[4] || button.buttons[5] || button.buttons[6] ||
        button.buttons[7] || button.valuators[0] || button.valuators[1])
        goto mismatch;
    if (ordinal == 0) {
        recipient->client = (__u64)client;
        recipient->os_private = os_private;
        snapshot->nonce[0] = config->nonce[0];
        snapshot->nonce[1] = config->nonce[1];
    } else if (recipient->client != (__u64)client ||
               recipient->os_private != os_private) {
        goto mismatch;
    }

    snapshot->events[ordinal] = (struct click_event){
        .observed_ns = now,
        .ordinal = ordinal + 1,
        .server_time = event->time,
        .xid = event->xid,
        .root = event->root,
        .root_x = event->root_x,
        .root_y = event->root_y,
        .event_x = event->event_x,
        .event_y = event->event_y,
        .sequence = event->sequence,
        .device = event->device,
        .source = event->source,
        .kind = kind,
    };
    snapshot->committed++;
    return;

unreadable:
    snapshot->lost = 1;
    return;
mismatch:
    snapshot->invalid = 1;
}

#ifndef STUDIO_XORG_CLICK_OFFLINE
/* The AMD64 Linux perf uprobe pt_regs slots, not the user C struct layout. */
struct x86_probe_regs {
    __u64 prefix[12];
    __u64 dx, si, di;
};
_Static_assert(__builtin_offsetof(struct x86_probe_regs, dx) == 96 &&
               __builtin_offsetof(struct x86_probe_regs, si) == 104 &&
               __builtin_offsetof(struct x86_probe_regs, di) == 112,
               "AMD64 perf uprobe register offsets");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct click_config);
} click_plan SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY);
    __type(key, __u32);
    __type(value, struct click_snapshot);
} click_result SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_WRONLY);
    __type(key, __u32);
    __type(value, struct click_recipient);
} click_recipient SEC(".maps");

SEC("uprobe")
int stock_click(struct x86_probe_regs *regs)
{
    __u32 key = 0;
    const struct click_config *config = bpf_map_lookup_elem(&click_plan, &key);
    __u64 self = bpf_get_current_pid_tgid();

    /* Exact selected leader only. The admission does not cover input workers,
     * other servers executing the same image, or inherited tasks. */
    if (!config || self >> 32 != config->server_pid ||
        (__u32)self != config->server_pid)
        return 0;
    struct click_snapshot *snapshot = bpf_map_lookup_elem(&click_result, &key);
    struct click_recipient *recipient = bpf_map_lookup_elem(&click_recipient, &key);
    if (snapshot && recipient)
        observe_click(config, snapshot, recipient, bpf_ktime_get_ns(),
                      (const char *)regs->di, (__u32)regs->si, (const char *)regs->dx);
    /* Never put the observed call or its arguments in a perf event sample. */
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
#endif
