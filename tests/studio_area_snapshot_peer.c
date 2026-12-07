/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "studio_area_snapshot.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>

struct studio_mutter_area { int unused; };
struct studio_pipewire_area { int unused; };
static struct studio_mutter_area source;
static struct studio_pipewire_area consumer;
static int phase, loan;
static bool start_ok, capture_ok, close_ok, source_gone, consumer_gone;
static uint64_t frame_deadline, retirement_deadline;

enum studio_mutter_area_result studio_mutter_area_start(
    studio_mutter_area *mutter, int32_t x, int32_t y, int32_t w, int32_t h,
    uint64_t deadline, uint32_t *node)
{
    assert(mutter == &source && phase++ == 0);
    assert(x == 50 && y == 20 && w == 100 && h == 10 && deadline == frame_deadline);
    *node = start_ok ? 28 : 0;
    return start_ok ? STUDIO_MUTTER_AREA_OK : STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED;
}

enum studio_pipewire_area_result studio_pipewire_area_capture(
    studio_pipewire_area *pipewire, uint32_t node, uint32_t w, uint32_t h,
    uint64_t deadline, struct studio_pipewire_area_frame *out)
{
    assert(pipewire == &consumer && phase++ == 1 && start_ok);
    assert(node == 28 && w == 100 && h == 10 && deadline == frame_deadline);
    loan = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(loan >= 3);
    *out = (struct studio_pipewire_area_frame){.fd = loan, .node = node, .serial = 344};
    return capture_ok ? STUDIO_PIPEWIRE_AREA_OK : STUDIO_PIPEWIRE_AREA_FRAME_UNVERIFIED;
}

enum studio_mutter_area_result studio_mutter_area_stop(
    studio_mutter_area *mutter, uint64_t deadline)
{
    assert(mutter == &source && phase++ == (start_ok ? 2 : 1)
           && deadline == retirement_deadline);
    return close_ok ? STUDIO_MUTTER_AREA_OK : STUDIO_MUTTER_AREA_RETIREMENT_UNVERIFIED;
}

struct studio_pipewire_area_retirement studio_pipewire_area_retire(
    studio_pipewire_area *pipewire, uint64_t deadline)
{
    assert(pipewire == &consumer && phase++ == (start_ok ? 3 : 2)
           && deadline == retirement_deadline);
    return (struct studio_pipewire_area_retirement){
        .source = source_gone ? STUDIO_PIPEWIRE_AREA_RETIRED : STUDIO_PIPEWIRE_AREA_UNVERIFIED,
        .consumer = consumer_gone ? STUDIO_PIPEWIRE_AREA_RETIRED : STUDIO_PIPEWIRE_AREA_UNVERIFIED,
    };
}

int main(void)
{
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    frame_deadline = ((uint64_t)now.tv_sec + 5) * 1000000 + now.tv_nsec / 1000;
    retirement_deadline = frame_deadline + 1000000;
    struct studio_pipewire_area_frame refused;
    assert(studio_area_snapshot(&source, &consumer, 50, 20, 100, 10, 0,
                               retirement_deadline, &refused)
           == STUDIO_AREA_SNAPSHOT_SOURCE_UNVERIFIED);
    assert(phase == 0 && refused.fd == -1);
    for (unsigned flags = 0; flags < 32; flags++) {
        start_ok = flags & 1;
        capture_ok = flags & 2;
        close_ok = flags & 4;
        source_gone = flags & 8;
        consumer_gone = flags & 16;
        phase = 0;
        loan = -1;
        struct studio_pipewire_area_frame out;
        const enum studio_area_snapshot_result result = studio_area_snapshot(
            &source, &consumer, 50, 20, 100, 10, frame_deadline, retirement_deadline, &out);
        assert(phase == (start_ok ? 4 : 3));
        if (flags == 31) {
            assert(result == STUDIO_AREA_SNAPSHOT_OK);
            assert(out.fd == loan && out.node == 28 && out.serial == 344);
            assert(close(out.fd) == 0);
        } else {
            assert(out.fd == -1 && out.node == 0 && out.serial == 0);
            assert(result == (close_ok && source_gone && consumer_gone
                    ? STUDIO_AREA_SNAPSHOT_SOURCE_UNVERIFIED
                    : STUDIO_AREA_SNAPSHOT_RETIREMENT_UNVERIFIED));
            if (loan >= 3)
                assert(fcntl(loan, F_GETFD) == -1 && errno == EBADF);
        }
    }
    return 0;
}
