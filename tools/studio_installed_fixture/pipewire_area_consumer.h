/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef STUDIO_PIPEWIRE_AREA_CONSUMER_H
#define STUDIO_PIPEWIRE_AREA_CONSUMER_H

#include <stdint.h>
#include <sys/types.h>

struct pw_core;
typedef struct studio_pipewire_area studio_pipewire_area;

enum studio_pipewire_area_result {
    STUDIO_PIPEWIRE_AREA_OK = 0,
    STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED,
    STUDIO_PIPEWIRE_AREA_FRAME_UNVERIFIED,
};

enum studio_pipewire_area_disposition {
    STUDIO_PIPEWIRE_AREA_UNVERIFIED = 0,
    STUDIO_PIPEWIRE_AREA_NOT_CREATED,
    STUDIO_PIPEWIRE_AREA_RETIRED,
};

struct studio_pipewire_area_frame {
    int fd;                    /* Caller owns this sealed, exact packed BGRx copy. */
    uint32_t node;
    uint64_t serial;
};

struct studio_pipewire_area_retirement {
    enum studio_pipewire_area_disposition source;
    enum studio_pipewire_area_disposition consumer; /* Includes its Link if attempted. */
};

/* One-shot fixture component. All calls run on the sole owner thread, using
 * absolute CLOCK_MONOTONIC microsecond deadlines. No desktop discovery.
 *
 * The fixture must supply a dedicated native core already connected to the
 * independently pinned, trusted same-seat server, with a complete registry
 * view for the endpoints, stable read permissions, no untrusted graph writers
 * and controlled client configuration. Registry round trips don't make
 * PipeWire control and data updates atomic. The main loop and context stay
 * caller-owned and unused by anyone else.
 *
 * Independently check the original compositor pidfd and socket credentials in
 * the server's PID/user namespaces (no inherited or delegated connection). This
 * component duplicates the pidfd and checks it against server credentials.
 *
 * Open BEFORE creating the Mutter area. Takes exclusive custody of *seat_core
 * (sets it to NULL), even on refusal.
 */
enum studio_pipewire_area_result studio_pipewire_area_open(
    struct pw_core **seat_core, int compositor_pidfd, pid_t pid, uid_t uid, gid_t gid,
    uint64_t deadline, studio_pipewire_area **out);

/* Pass only the successful same-seat Mutter RecordArea announcement and its
 * exact reviewed 1x dimensions. The Mutter request, not PipeWire, proves crop
 * origin. Call at most once. A successful loan is provisional: don't use its
 * contents as evidence until Mutter closure, both retirements and the fixture
 * binding recheck are positive. Close the loan on every outcome.
 */
enum studio_pipewire_area_result studio_pipewire_area_capture(
    studio_pipewire_area *area, uint32_t node, uint32_t width, uint32_t height,
    uint64_t deadline, struct studio_pipewire_area_frame *out);

/* Always call once AFTER attempting Stop on the original Mutter sender.
 * Destroys only this component's Link and consumer. Source retirement is an
 * independent readback of the admitted Node/Port disappearing; it cannot
 * substitute for Session.Closed. Unidentified source creation is always
 * unverified; only the Mutter side can say whether it was never attempted.
 */
struct studio_pipewire_area_retirement studio_pipewire_area_retire(
    studio_pipewire_area *area, uint64_t deadline);

/* Last-resort owned teardown and disconnect. No positive retirement readback. */
void studio_pipewire_area_free(studio_pipewire_area *area);

#endif
