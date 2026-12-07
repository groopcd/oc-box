/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef STUDIO_AREA_SNAPSHOT_H
#define STUDIO_AREA_SNAPSHOT_H

#include "mutter_record_area.h"
#include "pipewire_area_consumer.h"

enum studio_area_snapshot_result {
    STUDIO_AREA_SNAPSHOT_OK = 0,
    STUDIO_AREA_SNAPSHOT_SOURCE_UNVERIFIED,
    STUDIO_AREA_SNAPSHOT_RETIREMENT_UNVERIFIED,
};

/* The caller owns the exact seat/geometry and operator approvals. Use a live
 * Mutter sender and a fresh PipeWire witness opened before the request. The
 * same bound components cover both the frame and its native retirement.
 * Deadlines are absolute CLOCK_MONOTONIC usec. The adapter owns both component
 * lifetimes; a valid attempt spends the PipeWire witness. The only successful
 * output is a caller-owned sealed frame, once all retirement is confirmed.
 */
enum studio_area_snapshot_result studio_area_snapshot(
    studio_mutter_area *mutter, studio_pipewire_area *pipewire,
    int32_t x, int32_t y, int32_t width, int32_t height,
    uint64_t frame_deadline, uint64_t retirement_deadline,
    struct studio_pipewire_area_frame *out);

#endif
