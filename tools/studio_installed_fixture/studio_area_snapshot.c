/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "studio_area_snapshot.h"

#include <stdbool.h>
#include <time.h>
#include <unistd.h>

static bool current(uint64_t deadline)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0
           && (uint64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000 < deadline;
}

enum studio_area_snapshot_result studio_area_snapshot(
    studio_mutter_area *mutter, studio_pipewire_area *pipewire,
    int32_t x, int32_t y, int32_t width, int32_t height,
    uint64_t frame_deadline, uint64_t retirement_deadline,
    struct studio_pipewire_area_frame *out)
{
    if (out)
        *out = (struct studio_pipewire_area_frame){.fd = -1};
    if (!mutter || !pipewire || !out || frame_deadline >= retirement_deadline
        || !current(frame_deadline))
        return STUDIO_AREA_SNAPSHOT_SOURCE_UNVERIFIED;

    uint32_t node = 0;
    struct studio_pipewire_area_frame frame = {.fd = -1};
    const bool started = studio_mutter_area_start(
        mutter, x, y, width, height, frame_deadline, &node
    ) == STUDIO_MUTTER_AREA_OK;
    const bool captured = started && studio_pipewire_area_capture(
        pipewire, node, width, height, frame_deadline, &frame
    ) == STUDIO_PIPEWIRE_AREA_OK;
    const enum studio_mutter_area_result closed =
        studio_mutter_area_stop(mutter, retirement_deadline);
    const struct studio_pipewire_area_retirement retired =
        studio_pipewire_area_retire(pipewire, retirement_deadline);
    if (captured && node && frame.node == node && frame.serial && frame.fd >= 3
        && closed == STUDIO_MUTTER_AREA_OK
        && retired.source == STUDIO_PIPEWIRE_AREA_RETIRED
        && retired.consumer == STUDIO_PIPEWIRE_AREA_RETIRED
        && current(retirement_deadline)) {
        *out = frame;
        return STUDIO_AREA_SNAPSHOT_OK;
    }
    if (frame.fd >= 3)
        close(frame.fd);
    if (closed == STUDIO_MUTTER_AREA_RETIREMENT_UNVERIFIED
        || retired.consumer == STUDIO_PIPEWIRE_AREA_UNVERIFIED
        || (started && retired.source != STUDIO_PIPEWIRE_AREA_RETIRED)
        || (!started && retired.source == STUDIO_PIPEWIRE_AREA_UNVERIFIED)
        || !current(retirement_deadline))
        return STUDIO_AREA_SNAPSHOT_RETIREMENT_UNVERIFIED;
    return STUDIO_AREA_SNAPSHOT_SOURCE_UNVERIFIED;
}
