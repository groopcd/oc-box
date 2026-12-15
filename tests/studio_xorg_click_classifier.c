/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Exercise the exact BPF classifier on inert memory, without loading it. */
#include <assert.h>
#include <string.h>

static const void *unreadable;

static int bpf_probe_read_user(void *dest, unsigned int size, const void *src)
{
    if (src == unreadable)
        return -1;
    memcpy(dest, src, size);
    return 0;
}

#define STUDIO_XORG_CLICK_OFFLINE
#include "../tools/studio_installed_fixture/xorg_click_trace.bpf.c"

static const struct click_config plan = {
    .expires_ns = 1000, .nonce = {6, 8}, .resource_base = 0x00400000,
    .client_index = 2, .xid = 0x00400020, .root = 0x1001,
    .root_x = 120 << 16, .root_y = 54 << 16,
    .event_x = 20 << 16, .event_y = 24 << 16,
    .xi_opcode = 131, .device = 2, .source = 4,
};

static void call(struct click_snapshot *snapshot, struct click_recipient *recipient,
                 const char *client, const struct xi_button *button, unsigned size)
{
    observe_click(&plan, snapshot, recipient, 100 + button->event.kind,
                  client, size, (const char *)button);
}

int main(void)
{
    char client[160] = {0};
    __u32 base = plan.resource_base, sequence = 0x1ffff;
    __u16 index = 2;
    __u64 os_private = 0xCAFE;
    memcpy(client + 8, &os_private, sizeof(os_private));
    memcpy(client + 48, &base, sizeof(base));
    memcpy(client + 52, &index, sizeof(index));
    memcpy(client + 76, &sequence, sizeof(sequence));
    struct xi_button press = {
        .event = {
            .type = 35, .extension = 131, .sequence = 0xffff, .length = 22,
            .kind = 4, .device = 2, .time = 20, .detail = 1,
            .root = plan.root, .xid = plan.xid, .source = 4,
            .root_x = plan.root_x, .root_y = plan.root_y,
            .event_x = plan.event_x, .event_y = plan.event_y,
            .buttons_len = 8, .valuators_len = 2,
        },
    };
    struct xi_button release = press;
    release.event.kind = 5;
    release.event.time = 21;
    release.buttons[0] = 2;

    struct click_recipient recipient = {0};
    struct click_snapshot snapshot = {0}, empty = {0};

    char other_client[sizeof(client)] = {0};
    unreadable = &press; /* Other client: payload must not be read at all. */
    call(&snapshot, &recipient, other_client, &press, sizeof(press));
    unreadable = NULL;
    struct xi_button other = press;
    other.event.kind = 15; /* RawButtonPress is never a candidate. */
    call(&snapshot, &recipient, client, &other, sizeof(other));
    other.event.extension++;
    other.event.kind = 4;
    call(&snapshot, &recipient, client, &other, sizeof(other));
    observe_click(&plan, &snapshot, &recipient, plan.expires_ns, client,
                  sizeof(press), (const char *)&press);
    assert(!memcmp(&empty, &snapshot, sizeof(snapshot)));

    call(&snapshot, &recipient, client, &press, sizeof(press));
    call(&snapshot, &recipient, client, &release, sizeof(release));
    assert(snapshot.candidates == 2 && snapshot.committed == 2);
    assert(!snapshot.lost && !snapshot.invalid);
    assert(snapshot.nonce[0] == 6 && snapshot.nonce[1] == 8);
    assert(snapshot.events[0].ordinal == 1 && snapshot.events[0].kind == 4);
    assert(snapshot.events[1].ordinal == 2 && snapshot.events[1].kind == 5);
    assert(snapshot.events[0].xid == plan.xid && snapshot.events[1].root == plan.root);
    assert(snapshot.events[0].root_x == plan.root_x &&
           snapshot.events[1].event_y == plan.event_y);
    assert(snapshot.events[0].sequence == 0xffff && snapshot.events[1].device == 2 &&
           snapshot.events[1].source == 4);
    struct click_snapshot complete = snapshot;
    call(&snapshot, &recipient, client, &press, sizeof(press));
    assert(snapshot.candidates == 3 && snapshot.committed == 2);
    assert(!memcmp(snapshot.events, complete.events, sizeof(snapshot.events)));

    /* No malformed or out-of-scope candidate projects any packet bytes. */
#define REJECT(change) do { \
    snapshot = empty; \
    other = press; \
    change; \
    call(&snapshot, &recipient, client, &other, sizeof(other)); \
    assert(snapshot.candidates == 1 && snapshot.invalid && !snapshot.committed); \
    assert(!memcmp(snapshot.events, empty.events, sizeof(snapshot.events))); \
} while (0)
    REJECT(other.event.type |= 0x80);
    REJECT(other.event.length++);
    REJECT(other.event.xid++);
    REJECT(other.event.root++);
    REJECT(other.event.root_x++);
    REJECT(other.event.event_y++);
    REJECT(other.event.source++);
    REJECT(other.event.device++);
    REJECT(other.event.detail++);
    REJECT(other.event.child = 1);
    REJECT(other.event.flags = 1);
    REJECT(other.event.modifiers[3] = 1);
    REJECT(other.event.group = 1);
    REJECT(other.event.sequence = 4);
    REJECT(other.event.kind = 5);
    REJECT(other.event.buttons_len = 0);
    REJECT(other.event.valuators_len = 0);
    REJECT(other.buttons[0] = 2);
    REJECT(other.buttons[7] = 1);
    REJECT(other.valuators[1] = 1);
    REJECT(client[56] = 1);
    REJECT(client[56] = 8);
#undef REJECT
    client[56] = 0;

    snapshot = empty;
    call(&snapshot, &recipient, client, &press, 80);
    assert(snapshot.invalid && !snapshot.committed);

    snapshot = empty;
    unreadable = client + 76;
    call(&snapshot, &recipient, client, &press, sizeof(press));
    assert(snapshot.lost && !snapshot.committed);
    unreadable = NULL;

    snapshot = empty;
    call(&snapshot, &recipient, client, &press, sizeof(press));
    memcpy(other_client, client, sizeof(client));
    call(&snapshot, &recipient, other_client, &release, sizeof(release));
    assert(snapshot.invalid && snapshot.committed == 1);

    snapshot = empty;
    call(&snapshot, &recipient, client, &press, sizeof(press));
    client[8] ^= 1;
    call(&snapshot, &recipient, client, &release, sizeof(release));
    assert(snapshot.invalid && snapshot.committed == 1);
    return 0;
}
