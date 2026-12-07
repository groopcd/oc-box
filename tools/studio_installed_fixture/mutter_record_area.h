/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef STUDIO_MUTTER_RECORD_AREA_H
#define STUDIO_MUTTER_RECORD_AREA_H

#include <stdint.h>
#include <systemd/sd-bus.h>

/* Private fixture component for the audited Mutter 48.7 contract. No seat
 * discovery, approval, or PipeWire connection. The pinned fixture must supply
 * a dedicated ready bus (without FD negotiation) on the checked live seat,
 * the compositor's independently checked unique name on that bus, and the
 * exact reviewed 1x stage rectangle. Single-owner, synchronous; all deadlines
 * are absolute CLOCK_MONOTONIC usec.
 */
typedef struct studio_mutter_area studio_mutter_area;

enum studio_mutter_area_result {
    STUDIO_MUTTER_AREA_OK = 0,
    STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED,
    STUDIO_MUTTER_AREA_RETIREMENT_UNVERIFIED,
};

/* Takes exclusive custody of *seat_bus (sets it to NULL), even on refusal. */
enum studio_mutter_area_result studio_mutter_area_open(
    sd_bus **seat_bus, const char *checked_owner, uint64_t deadline,
    studio_mutter_area **out);

/* On success, *node is the ID announced for this exact RecordArea stream.
 * The request's origin comes from its RecordArea arguments; Stream.Parameters
 * is not used as origin evidence.
 * It must only be consumed on the independently pinned PipeWire connection.
 * Always call stop after an attempt, even on start failure; no retry in between.
 */
enum studio_mutter_area_result studio_mutter_area_start(
    studio_mutter_area *area, int32_t x, int32_t y, int32_t width, int32_t height,
    uint64_t deadline, uint32_t *node);

/* Stop on the original sender and verify Session.Closed. A failed start can
 * already have a positive Closed or have never attempted CreateSession.
 * Uncertain cleanup drops the sender as a fallback and poisons this handle.
 * SOURCE_UNVERIFIED here means the session closed but the sample is invalid.
 * This does not verify the PipeWire node or consumer retirement.
 */
enum studio_mutter_area_result studio_mutter_area_stop(
    studio_mutter_area *area, uint64_t deadline);

/* Last-resort disconnect; freeing an unfinished attempt is not proof of close. */
void studio_mutter_area_free(studio_mutter_area *area);

#endif
