/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Synthetic peers on an isolated dbus-daemon. No compositor or PipeWire. */
#define _POSIX_C_SOURCE 200809L
#include "mutter_record_area.h"

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CAST "org.gnome.Mutter.ScreenCast"
#define ROOT "/org/gnome/Mutter/ScreenCast"
#define SESSION CAST ".Session"
#define STREAM CAST ".Stream"
#define DBUS "org.freedesktop.DBus"
#define DISPLAY "org.gnome.Mutter.DisplayConfig"
#define MODE "siiddada{sv}"
#define MONITOR "(ssss)a(" MODE ")a{sv}"
#define LOGICAL "iiduba(ssss)a{sv}"

static const char *scenario;
static sd_bus *other;
static char *creator;
static char session[100], stream[100];
static unsigned int attempts;

static bool is(const char *name) { return strcmp(scenario, name) == 0; }

static sd_bus *connect_to(const char *address)
{
    sd_bus *bus = NULL;
    assert(sd_bus_new(&bus) >= 0);
    assert(sd_bus_set_address(bus, address) >= 0);
    assert(sd_bus_set_bus_client(bus, 1) >= 0);
    assert(sd_bus_negotiate_fds(bus, 0) >= 0);
    assert(sd_bus_set_method_call_timeout(bus, 1000000) >= 0);
    assert(sd_bus_start(bus) >= 0);
    const char *unique;
    assert(sd_bus_get_unique_name(bus, &unique) >= 0);
    return bus;
}

static int gone(sd_bus_message *msg, void *data, sd_bus_error *error)
{
    (void)data;
    (void)error;
    const char *name, *previous, *next;
    assert(sd_bus_message_read(msg, "sss", &name, &previous, &next) > 0);
    if (creator && !strcmp(name, creator) && !strcmp(previous, creator) && !*next)
        puts("disconnected");
    return 0;
}

static int announce(sd_bus *bus, const char *path, const char *destination,
                    const char *signature, uint32_t node)
{
    sd_bus_message *signal = NULL;
    assert(sd_bus_message_new_signal(bus, &signal, path, STREAM, "PipeWireStreamAdded") >= 0);
    if (destination)
        assert(sd_bus_message_set_destination(signal, destination) >= 0);
    if (!strcmp(signature, "u"))
        assert(sd_bus_message_append(signal, signature, node) >= 0);
    else
        assert(sd_bus_message_append(signal, signature, "foreign payload") >= 0);
    assert(sd_bus_send(bus, signal, NULL) >= 0);
    sd_bus_message_unref(signal);
    return 0;
}

static void check_record(sd_bus_message *msg)
{
    int32_t x, y, width, height;
    uint32_t cursor;
    const char *key;
    assert(sd_bus_message_has_signature(msg, "iiiia{sv}") > 0);
    assert(sd_bus_message_read(msg, "iiii", &x, &y, &width, &height) > 0);
    assert(x == 745 && y == 103 && width == 152 && height == 38);
    assert(sd_bus_message_enter_container(msg, 'a', "{sv}") > 0);
    assert(sd_bus_message_read(msg, "{sv}", &key, "u", &cursor) > 0);
    assert(!strcmp(key, "cursor-mode") && cursor == 0);
    assert(sd_bus_message_exit_container(msg) > 0);
}

static int report_stage(sd_bus *bus, sd_bus_message *msg)
{
    sd_bus_message *reply = NULL;
    assert(sd_bus_message_new_method_return(msg, &reply) >= 0);
    assert(sd_bus_message_append(reply, "u", (uint32_t)42) >= 0);
    assert(sd_bus_message_open_container(reply, 'a', "(" MONITOR ")") >= 0);
    assert(sd_bus_message_open_container(reply, 'r', MONITOR) >= 0);
    assert(sd_bus_message_append(reply, "(ssss)", "output", "vendor", "product", "serial") >= 0);
    assert(sd_bus_message_open_container(reply, 'a', "(" MODE ")") >= 0);
    assert(sd_bus_message_append(reply, "(" MODE ")", "1280x800", 1280, 800,
                                 60.0, 1.0, 1, 1.0, 1, "is-current", "b", 1) >= 0);
    assert(sd_bus_message_close_container(reply) >= 0);
    assert(sd_bus_message_append(reply, "a{sv}", 0) >= 0);
    assert(sd_bus_message_close_container(reply) >= 0);
    assert(sd_bus_message_close_container(reply) >= 0);
    assert(sd_bus_message_open_container(reply, 'a', "(" LOGICAL ")") >= 0);
    assert(sd_bus_message_append(reply, "(" LOGICAL ")", 0, 0, is("stage-scaled") ? 2.0 : 1.0,
                                 (uint32_t)0, 1, 1, "output", "vendor", "product", "serial", 0) >= 0);
    assert(sd_bus_message_close_container(reply) >= 0);
    assert(sd_bus_message_append(reply, "a{sv}", 0) >= 0);
    int result = sd_bus_send(bus, reply, NULL);
    sd_bus_message_unref(reply);
    return result;
}

static int serve(sd_bus_message *msg, void *data, sd_bus_error *error)
{
    (void)error;
    sd_bus *bus = data;
    uint8_t type;
    assert(sd_bus_message_get_type(msg, &type) >= 0);
    if (type != SD_BUS_MESSAGE_METHOD_CALL)
        return 0;

    const char *path = sd_bus_message_get_path(msg), *name = sd_bus_message_get_member(msg);
    const char *unique, *sender = sd_bus_message_get_sender(msg);
    assert(sd_bus_get_unique_name(bus, &unique) >= 0);
    assert(!strcmp(sd_bus_message_get_destination(msg), unique));
    assert(sd_bus_message_get_auto_start(msg) == 0);
    assert(sd_bus_message_get_allow_interactive_authorization(msg) == 0);
    if (!creator)
        creator = strdup(sender);
    assert(creator && !strcmp(sender, creator));

    puts(name);
    if (sd_bus_message_is_method_call(msg, DISPLAY, "GetCurrentState")) {
        assert(!strcmp(path, "/org/gnome/Mutter/DisplayConfig"));
        assert(sd_bus_message_has_signature(msg, "") > 0);
        return report_stage(bus, msg);
    }
    if (sd_bus_message_is_method_call(msg, DBUS ".Properties", "Get")) {
        const char *interface, *property;
        assert(!strcmp(path, ROOT) && sd_bus_message_has_signature(msg, "ss") > 0);
        assert(sd_bus_message_read(msg, "ss", &interface, &property) > 0);
        assert(!strcmp(interface, CAST) && !strcmp(property, "Version"));
        if (is("version-type"))
            return sd_bus_reply_method_return(msg, "v", "u", (uint32_t)4);
        return sd_bus_reply_method_return(msg, "v", "i", is("version") ? 3 : 4);
    }
    if (sd_bus_message_is_method_call(msg, CAST, "CreateSession")) {
        assert(!strcmp(path, ROOT) && sd_bus_message_has_signature(msg, "a{sv}") > 0);
        assert(sd_bus_message_enter_container(msg, 'a', "{sv}") > 0);
        assert(sd_bus_message_exit_container(msg) > 0);
        ++attempts;
        snprintf(session, sizeof(session), ROOT "/Session/u%u", attempts);
        snprintf(stream, sizeof(stream), ROOT "/Stream/u%u", attempts);
        if (is("create-path"))
            return sd_bus_reply_method_return(msg, "o", ROOT "/Session/u01");
        if (is("create-timeout"))
            return 1;
        return sd_bus_reply_method_return(msg, "o", session);
    }

    assert(!strcmp(path, session));
    if (sd_bus_message_is_method_call(msg, SESSION, "RecordArea")) {
        check_record(msg);
        if (is("record-error"))
            return sd_bus_reply_method_errorf(msg, SD_BUS_ERROR_FAILED, "private peer error");
        if (is("record-path"))
            return sd_bus_reply_method_return(msg, "o", ROOT "/Session/u1");
        if (is("early-node"))
            announce(bus, stream, creator, "u", 10);
        return sd_bus_reply_method_return(msg, "o", stream);
    }
    assert(sd_bus_message_has_signature(msg, "") > 0);
    if (sd_bus_message_is_method_call(msg, SESSION, "Start")) {
        if (is("early-close"))
            assert(sd_bus_emit_signal(bus, session, SESSION, "Closed", "") >= 0);
        else if (is("wrong-sender"))
            announce(other, stream, creator, "u", 10);
        else if (is("wrong-path"))
            announce(bus, ROOT "/Stream/u999", creator, "u", 10);
        else if (is("broadcast"))
            announce(bus, stream, NULL, "u", 10);
        else if (is("node-type"))
            announce(bus, stream, creator, "s", 10);
        else if (is("early-node"))
            return sd_bus_reply_method_return(msg, "");
        else {
            announce(bus, stream, creator, "u", is("node-zero") ? 0 : 90 + attempts);
            if (is("duplicate"))
                announce(bus, stream, creator, "u", 12);
            if (is("replaced")) {
                assert(sd_bus_release_name(bus, CAST) >= 0);
                assert(sd_bus_request_name(other, CAST, 0) > 0);
            }
        }
        if (is("start-error"))
            return sd_bus_reply_method_errorf(msg, SD_BUS_ERROR_FAILED, "private peer error");
        return sd_bus_reply_method_return(msg, "");
    }
    assert(sd_bus_message_is_method_call(msg, SESSION, "Stop"));
    if (is("close-sender"))
        assert(sd_bus_emit_signal(other, session, SESSION, "Closed", "") >= 0);
    else if (is("close-path"))
        assert(sd_bus_emit_signal(bus, ROOT "/Session/u999", SESSION, "Closed", "") >= 0);
    else if (is("close-type"))
        assert(sd_bus_emit_signal(bus, session, SESSION, "Closed", "u", (uint32_t)0) >= 0);
    else if (!is("no-close"))
        assert(sd_bus_emit_signal(bus, session, SESSION, "Closed", "") >= 0);
    if (is("stop-reply"))
        return sd_bus_reply_method_return(msg, "u", (uint32_t)0);
    return sd_bus_reply_method_return(msg, "");
}

static void run_peer(const char *address)
{
    sd_bus *bus = connect_to(address);
    other = connect_to(address);
    const char *owner, *intruder;
    assert(sd_bus_request_name(bus, CAST, 0) > 0);
    if (!strncmp(scenario, "stage-", 6))
        assert(sd_bus_request_name(is("stage-rebound") ? other : bus, DISPLAY, 0) > 0);
    assert(sd_bus_get_unique_name(bus, &owner) >= 0);
    assert(sd_bus_get_unique_name(other, &intruder) >= 0);
    assert(sd_bus_match_signal(bus, NULL, DBUS, "/org/freedesktop/DBus", DBUS,
                               "NameOwnerChanged", gone, NULL) >= 0);
    assert(sd_bus_add_filter(bus, NULL, serve, bus) >= 0);
    printf("%s %s\n", owner, intruder);
    for (;;) {
        int progress = sd_bus_process(bus, NULL);
        assert(progress >= 0);
        if (!progress)
            assert(sd_bus_wait(bus, 1000000) >= 0);
    }
}

static uint64_t in_usec(uint64_t delta)
{
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    return (uint64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000 + delta;
}

static void run_client(const char *address, const char *owner)
{
    sd_bus *bus = connect_to(address);
    studio_mutter_area *capture = NULL;
    enum studio_mutter_area_result opened = studio_mutter_area_open(
        &bus, owner, in_usec(1000000), &capture);
    assert(!bus);
    if (is("version") || is("version-type") || is("owner")) {
        assert(opened == STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED && !capture);
        return;
    }
    assert(opened == STUDIO_MUTTER_AREA_OK && capture);
    uint32_t node = 42;
    assert(studio_mutter_area_start(capture, -1, 103, 152, 38, in_usec(500000), &node)
           == STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED && node == 0);
    assert(studio_mutter_area_stop(capture, in_usec(500000)) == STUDIO_MUTTER_AREA_OK);

    bool good_node = is("exact") || is("no-close") || is("close-sender") || is("close-path")
                     || is("close-type") || is("stop-reply");
    bool good_close = is("exact") || !good_node;
    if (is("create-path") || is("create-timeout"))
        good_close = false;
    for (unsigned int i = 1; i <= (is("exact") ? 2U : 1U); ++i) {
        assert(studio_mutter_area_start(capture, 745, 103, 152, 38, in_usec(500000), &node)
               == (good_node ? STUDIO_MUTTER_AREA_OK : STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED));
        assert(node == (good_node ? 90 + i : 0));
        assert(studio_mutter_area_stop(capture, in_usec(500000))
               == (good_close ? STUDIO_MUTTER_AREA_OK : STUDIO_MUTTER_AREA_RETIREMENT_UNVERIFIED));
    }
    if (!good_close) {
        assert(studio_mutter_area_start(capture, 745, 103, 152, 38, in_usec(500000), &node)
               == STUDIO_MUTTER_AREA_SOURCE_UNVERIFIED && node == 0);
        assert(studio_mutter_area_stop(capture, in_usec(500000))
               == STUDIO_MUTTER_AREA_RETIREMENT_UNVERIFIED);
    }
    studio_mutter_area_free(capture);
}

int main(int argc, char **argv)
{
    assert(argc >= 4);
    assert(setvbuf(stdout, NULL, _IONBF, 0) == 0);
    scenario = argv[3];
    if (!strcmp(argv[1], "peer"))
        run_peer(argv[2]);
    else {
        assert(!strcmp(argv[1], "client") && argc == 5);
        run_client(argv[2], argv[4]);
    }
    return 0;
}
