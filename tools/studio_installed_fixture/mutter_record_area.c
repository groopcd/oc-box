/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "mutter_record_area.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SCREENCAST "org.gnome.Mutter.ScreenCast"
#define ROOT "/org/gnome/Mutter/ScreenCast"
#define SESSION SCREENCAST ".Session"
#define STREAM SCREENCAST ".Stream"
#define SESSION_PREFIX ROOT "/Session/u"
#define STREAM_PREFIX ROOT "/Stream/u"
#define DBUS "org.freedesktop.DBus"
#define USEC_PER_SEC UINT64_C(1000000)

struct studio_mutter_area {
    sd_bus *bus;
    char *owner;
    char *sender;
    char session[sizeof(SESSION_PREFIX) + 10];
    sd_bus_slot *closed_match;
    sd_bus_slot *node_match;
    uint32_t node;
    bool create_attempted;
    bool starting;
    bool delivered;
    bool closed;
    bool bad_node;
    bool bad_close;
};

static uint64_t remaining(uint64_t deadline)
{
    struct timespec stamp;
    if (clock_gettime(CLOCK_MONOTONIC, &stamp) < 0)
        return 0;
    uint64_t now = (uint64_t)stamp.tv_sec * USEC_PER_SEC + stamp.tv_nsec / 1000;
    return now < deadline && deadline - now <= 60 * USEC_PER_SEC ? deadline - now : 0;
}

static bool same_string(const char *a, const char *b)
{
    return a && b && strcmp(a, b) == 0;
}

static bool new_call(sd_bus *bus, sd_bus_message **msg, const char *destination,
                     const char *path, const char *interface, const char *member)
{
    return sd_bus_message_new_method_call(bus, msg, destination, path, interface, member) >= 0
           && sd_bus_message_set_auto_start(*msg, 0) >= 0
           && sd_bus_message_set_allow_interactive_authorization(*msg, 0) >= 0;
}

static bool call(sd_bus *bus, sd_bus_message *msg, const char *from,
                 uint64_t deadline, sd_bus_message **reply)
{
    uint64_t timeout = remaining(deadline);
    return timeout && sd_bus_call(bus, msg, timeout, NULL, reply) >= 0
           && same_string(sd_bus_message_get_sender(*reply), from);
}

static bool same_owner(studio_mutter_area *area, uint64_t deadline)
{
    sd_bus_message *msg = NULL, *reply = NULL;
    const char *owner = NULL;
    bool ok = new_call(area->bus, &msg, DBUS, "/org/freedesktop/DBus", DBUS, "GetNameOwner")
              && sd_bus_message_append(msg, "s", SCREENCAST) >= 0
              && call(area->bus, msg, DBUS, deadline, &reply)
              && sd_bus_message_has_signature(reply, "s") > 0
              && sd_bus_message_read(reply, "s", &owner) > 0
              && same_string(owner, area->owner) && remaining(deadline);
    sd_bus_message_unref(reply);
    sd_bus_message_unref(msg);
    return ok;
}

static bool checked_version(studio_mutter_area *area, uint64_t deadline)
{
    sd_bus_message *msg = NULL, *reply = NULL;
    int32_t version = 0;
    bool ok = new_call(area->bus, &msg, area->owner, ROOT, DBUS ".Properties", "Get")
              && sd_bus_message_append(msg, "ss", SCREENCAST, "Version") >= 0
              && call(area->bus, msg, area->owner, deadline, &reply)
              && sd_bus_message_has_signature(reply, "v") > 0
              && sd_bus_message_read(reply, "v", "i", &version) > 0
              && version == 4 && remaining(deadline);
    sd_bus_message_unref(reply);
    sd_bus_message_unref(msg);
    return ok;
}

static bool read_path(sd_bus_message *reply, const char *prefix, char *out, size_t size)
{
    const char *path = NULL;
    size_t start = strlen(prefix);
    if (sd_bus_message_has_signature(reply, "o") <= 0
        || sd_bus_message_read(reply, "o", &path) <= 0 || strncmp(path, prefix, start) != 0
        || path[start] < '1' || path[start] > '9')
        return false;

    const char *number = path + start;
    size_t digits = strspn(number, "0123456789");
    if (digits > 10 || number[digits] != '\0' || start + digits >= size
        || (digits == 10 && strcmp(number, "4294967295") > 0))
        return false;
    memcpy(out, path, start + digits + 1);
    return true;
}

static bool create_session(studio_mutter_area *area, uint64_t deadline)
{
    sd_bus_message *msg = NULL, *reply = NULL;
    bool ok = new_call(area->bus, &msg, area->owner, ROOT, SCREENCAST, "CreateSession")
              && sd_bus_message_append(msg, "a{sv}", 0) >= 0 && remaining(deadline);
    if (ok) {
        /* A timeout or malformed reply can leave a session without a known path. */
        area->create_attempted = true;
        ok = call(area->bus, msg, area->owner, deadline, &reply)
             && read_path(reply, SESSION_PREFIX, area->session, sizeof(area->session));
    }
    sd_bus_message_unref(reply);
    sd_bus_message_unref(msg);
    return ok;
}

static bool record_area(studio_mutter_area *area, int32_t x, int32_t y,
                        int32_t width, int32_t height, uint64_t deadline,
                        char *path, size_t size)
{
    sd_bus_message *msg = NULL, *reply = NULL;
    bool ok = new_call(area->bus, &msg, area->owner, area->session, SESSION, "RecordArea")
              && sd_bus_message_append(msg, "iiiia{sv}", x, y, width, height,
                                       1, "cursor-mode", "u", (uint32_t)0) >= 0
              && call(area->bus, msg, area->owner, deadline, &reply)
              && read_path(reply, STREAM_PREFIX, path, size);
    sd_bus_message_unref(reply);
    sd_bus_message_unref(msg);
    return ok;
}

static bool session_command(studio_mutter_area *area, const char *member, uint64_t deadline)
{
    sd_bus_message *msg = NULL, *reply = NULL;
    bool ok = new_call(area->bus, &msg, area->owner, area->session, SESSION, member)
              && call(area->bus, msg, area->owner, deadline, &reply)
              && sd_bus_message_has_signature(reply, "") > 0;
    sd_bus_message_unref(reply);
    sd_bus_message_unref(msg);
    return ok;
}

static int node_added(sd_bus_message *msg, void *userdata, sd_bus_error *error)
{
    (void)error;
    studio_mutter_area *area = userdata;
    uint32_t node = 0;
    if (!area->starting || area->closed || area->node
        || !same_string(sd_bus_message_get_destination(msg), area->sender)
        || sd_bus_message_has_signature(msg, "u") <= 0
        || sd_bus_message_read(msg, "u", &node) <= 0 || node == 0 || node == UINT32_MAX)
        area->bad_node = true;
    else
        area->node = node;
    return 0;
}

static int session_closed(sd_bus_message *msg, void *userdata, sd_bus_error *error)
{
    (void)error;
    studio_mutter_area *area = userdata;
    if (area->closed || sd_bus_message_get_destination(msg)
        || sd_bus_message_has_signature(msg, "") <= 0)
        area->bad_close = true;
    else
        area->closed = true;
    return 0;
}

static bool subscribe(studio_mutter_area *area, sd_bus_slot **slot, const char *path,
                      const char *interface, const char *member,
                      sd_bus_message_handler_t callback, uint64_t deadline)
{
    uint64_t timeout = remaining(deadline);
    /* sd_bus_match_signal waits for the daemon's AddMatch acknowledgement. */
    return timeout && sd_bus_set_method_call_timeout(area->bus, timeout) >= 0
           && sd_bus_match_signal(area->bus, slot, area->owner, path, interface, member,
                                  callback, area) >= 0 && remaining(deadline);
}

enum wait_for { QUEUED, NODE, CLOSED };

static bool dispatch(studio_mutter_area *area, enum wait_for wanted, uint64_t deadline)
{
    while (remaining(deadline)) {
        sd_bus_message *msg = NULL;
        int count = sd_bus_process(area->bus, &msg);
        sd_bus_message_unref(msg);
        if (count < 0)
            return false;
        if (count > 0)
            continue;
        if (wanted == QUEUED || area->closed || area->bad_close
            || (wanted == NODE && (area->node || area->bad_node)))
            return remaining(deadline) != 0;
        uint64_t timeout = remaining(deadline);
        if (!timeout || sd_bus_wait(area->bus, timeout) < 0)
            return false;
    }
    return false;
}

static void reset_attempt(studio_mutter_area *area)
{
    area->node_match = sd_bus_slot_unref(area->node_match);
    area->closed_match = sd_bus_slot_unref(area->closed_match);
    area->session[0] = '\0';
    area->node = 0;
    area->create_attempted = area->starting = area->delivered = false;
    area->closed = area->bad_node = area->bad_close = false;
}

static bool open_bus(studio_mutter_area *area)
{
    const char *sender = NULL;
    if (sd_bus_is_ready(area->bus) <= 0 || sd_bus_is_bus_client(area->bus) <= 0
        || sd_bus_can_send(area->bus, 'h') != 0
        || sd_bus_get_unique_name(area->bus, &sender) < 0
        || !sender || sender[0] != ':' || same_string(sender, area->owner))
        return false;
    area->sender = strdup(sender);
    return area->sender != NULL;
}

enum studio_mutter_area_result studio_mutter_area_open(
    sd_bus **seat_bus, const char *checked_owner, uint64_t deadline, studio_mutter_area **out)
{
    sd_bus *bus = seat_bus ? *seat_bus : NULL;
    if (seat_bus)
        *seat_bus = NULL;
    if (out)
        *out = NULL;
    studio_mutter_area *area = calloc(1, sizeof(*area));
    if (!area) {
        sd_bus_close_unref(bus);
        return STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED;
    }
    area->bus = bus;
    if (!out || !bus || !checked_owner || checked_owner[0] != ':'
        || sd_bus_service_name_is_valid(checked_owner) <= 0
        || !(area->owner = strdup(checked_owner)) || !open_bus(area)
        || !same_owner(area, deadline) || !checked_version(area, deadline)) {
        studio_mutter_area_free(area);
        return STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED;
    }
    *out = area;
    return STUDIO_MUTTER_AREA_OK;
}

enum studio_mutter_area_result studio_mutter_area_start(
    studio_mutter_area *area, int32_t x, int32_t y, int32_t width, int32_t height,
    uint64_t deadline, uint32_t *node)
{
    if (node)
        *node = 0;
    char path[sizeof(STREAM_PREFIX) + 10];
    if (!area || !area->bus || !node || area->create_attempted
        || width < 1 || width > 512 || height < 1 || height > 56
        || x < 0 || y < 0 || x > 32767 - width || y > 32767 - height
        || !same_owner(area, deadline) || !create_session(area, deadline)
        || !subscribe(area, &area->closed_match, area->session, SESSION, "Closed",
                      session_closed, deadline)
        || !record_area(area, x, y, width, height, deadline, path, sizeof(path))
        || !subscribe(area, &area->node_match, path, STREAM, "PipeWireStreamAdded",
                      node_added, deadline)
        || !same_owner(area, deadline) || !dispatch(area, QUEUED, deadline)
        || area->closed || area->bad_close || area->bad_node)
        return STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED;

    area->starting = true;
    if (!session_command(area, "Start", deadline) || !dispatch(area, NODE, deadline)
        || area->closed || area->bad_close || area->bad_node || !area->node
        || !same_owner(area, deadline) || !dispatch(area, QUEUED, deadline)
        || area->closed || area->bad_close || area->bad_node)
        return STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED;
    area->delivered = true;
    *node = area->node;
    return STUDIO_MUTTER_AREA_OK;
}

enum studio_mutter_area_result studio_mutter_area_stop(studio_mutter_area *area,
                                                       uint64_t deadline)
{
    if (!area || !area->bus)
        return STUDIO_MUTTER_AREA_RETIREMENT_UNVERIFIED;
    if (!area->create_attempted)
        return STUDIO_MUTTER_AREA_OK;

    if (area->session[0]) {
        uint64_t timeout = remaining(deadline);
        if (!area->closed_match && timeout > 1) {
            /* A late CreateSession reply may have left no time to subscribe.
             * Leave part of the cleanup budget for Stop even if AddMatch fails. */
            subscribe(area, &area->closed_match, area->session, SESSION, "Closed",
                      session_closed, deadline - timeout / 2);
        }
        timeout = remaining(deadline);
        bool drained = timeout && dispatch(area, QUEUED, deadline - timeout / 2);
        bool early_close = area->closed;
        bool stopped = early_close || session_command(area, "Stop", deadline);
        if (stopped && area->closed_match && dispatch(area, CLOSED, deadline)
            && area->closed && !area->bad_close) {
            bool bad_source = area->delivered && (!drained || early_close || area->bad_node);
            reset_attempt(area);
            return bad_source ? STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED : STUDIO_MUTTER_AREA_OK;
        }
    }

    /* Mutter watches the creator's unique name, but disconnect is not readback. */
    sd_bus_close(area->bus);
    reset_attempt(area);
    area->bus = sd_bus_unref(area->bus);
    return STUDIO_MUTTER_AREA_RETIREMENT_UNVERIFIED;
}

void studio_mutter_area_free(studio_mutter_area *area)
{
    if (area) {
        if (area->bus)
            sd_bus_close(area->bus);
        reset_attempt(area);
        sd_bus_unref(area->bus);
        free(area->owner);
        free(area->sender);
        free(area);
    }
}
