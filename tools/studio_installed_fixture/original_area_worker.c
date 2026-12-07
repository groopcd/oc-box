/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "studio_area_snapshot.h"

#include <pipewire/impl-module.h>
#include <pipewire/pipewire.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DBUS "org.freedesktop.DBus"
#define SCREENCAST "org.gnome.Mutter.ScreenCast"
#define DISPLAY "org.gnome.Mutter.DisplayConfig"
#define MODE "siiddada{sv}"
#define MONITOR "(ssss)a(" MODE ")a{sv}"
#define LOGICAL "iiduba(ssss)a{sv}"

/* Local Linux ABI, never a file, argv, standard output or report. A zero
 * rectangle is a read-only stage probe. Otherwise there is exactly one crop.
 * Only the real snapshot success path sends an FD. */
struct request {
    uint64_t frame_deadline, stop_deadline;
    uint32_t stage_width, stage_height, serial;
    uint32_t x, y, width, height;
    uint32_t pid, uid, gid;
};

_Static_assert(sizeof(struct request) == 56, "request layout");

static uint64_t remaining(uint64_t deadline)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0;
    uint64_t usec = (uint64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
    return deadline > usec ? deadline - usec : 0;
}

static bool read_request(struct request *input, int fds[3], bool *crop)
{
    int socket_type;
    socklen_t socket_size = sizeof(socket_type);
    if (getsockopt(STDIN_FILENO, SOL_SOCKET, SO_TYPE, &socket_type, &socket_size) < 0
        || socket_type != SOCK_SEQPACKET)
        return false;
    union {
        struct cmsghdr aligned;
        unsigned char bytes[CMSG_SPACE(3 * sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))];
    } control = {0};
    struct iovec body = {input, sizeof(*input)};
    struct msghdr message = {
        .msg_iov = &body, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
    };
    struct pollfd ready = {STDIN_FILENO, POLLIN, 0};
    if (poll(&ready, 1, 1000) != 1
        || recvmsg(STDIN_FILENO, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT) != sizeof(*input)
        || message.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
        return false;
    *crop = input->width || input->height || input->x || input->y;
    const size_t size = (*crop ? 3 : 2) * sizeof(int);
    bool received_rights = false, received_credentials = false;
    for (struct cmsghdr *item = CMSG_FIRSTHDR(&message); item;
         item = CMSG_NXTHDR(&message, item)) {
        if (item->cmsg_level != SOL_SOCKET)
            return false;
        if (item->cmsg_type == SCM_RIGHTS && item->cmsg_len == CMSG_LEN(size)
            && !received_rights) {
            memcpy(fds, CMSG_DATA(item), size);
            received_rights = true;
        } else if (item->cmsg_type == SCM_CREDENTIALS && !received_credentials
                   && item->cmsg_len == CMSG_LEN(sizeof(struct ucred))) {
            struct ucred peer;
            memcpy(&peer, CMSG_DATA(item), sizeof(peer));
            if (peer.pid != getppid() || peer.uid != getuid() || peer.gid != getgid())
                return false;
            received_credentials = true;
        } else {
            return false;
        }
    }
    char extra;
    struct iovec trailing = {&extra, sizeof(extra)};
    struct msghdr end = {.msg_iov = &trailing, .msg_iovlen = 1};
    /* SO_PASSCRED makes even an empty extra record distinguishable from EOF. */
    ready.events = POLLIN | POLLRDHUP;
    if (!received_rights || !received_credentials
        || poll(&ready, 1, 1000) != 1 || !(ready.revents & POLLRDHUP)
        || recvmsg(STDIN_FILENO, &end, MSG_DONTWAIT) != 0 || end.msg_flags)
        return false;
    if (input->pid <= 1 || input->uid != getuid() || input->gid != getgid()
        || !input->stage_width || input->stage_width > 32767
        || !input->stage_height || input->stage_height > 32767
        || input->frame_deadline >= input->stop_deadline
        || !remaining(input->frame_deadline) || remaining(input->stop_deadline) > 10000000)
        return false;
    return !*crop || (input->width && input->width <= 512
        && input->height && input->height <= 56
        && input->width < input->stage_width && input->height < input->stage_height
        && input->x <= input->stage_width - input->width
        && input->y <= input->stage_height - input->height);
}

static sd_bus_message *query(sd_bus *bus, const char *dest, const char *path,
                             const char *iface, const char *member,
                             const char *value, uint64_t deadline)
{
    sd_bus_message *msg = NULL, *reply = NULL;
    uint64_t timeout = remaining(deadline);
    if (!timeout || sd_bus_message_new_method_call(bus, &msg, dest, path, iface, member) < 0
        || sd_bus_message_set_auto_start(msg, 0) < 0
        || (value && sd_bus_message_append(msg, "s", value) < 0)
        || sd_bus_call(bus, msg, timeout, NULL, &reply) < 0
        || !sd_bus_message_get_sender(reply)
        || strcmp(sd_bus_message_get_sender(reply), dest) != 0)
        reply = sd_bus_message_unref(reply);
    sd_bus_message_unref(msg);
    return reply;
}

static sd_bus_message *bus_query(sd_bus *bus, const char *member, const char *value,
                                 uint64_t deadline)
{
    return query(bus, DBUS, "/org/freedesktop/DBus", DBUS, member, value, deadline);
}

static bool owner_of(sd_bus *bus, const char *service, char owner[64], uint64_t deadline)
{
    sd_bus_message *reply = bus_query(bus, "GetNameOwner", service, deadline);
    const char *name = NULL;
    bool ok = reply && sd_bus_message_has_signature(reply, "s") > 0
        && sd_bus_message_read(reply, "s", &name) > 0
        && name[0] == ':' && strlen(name) < 64 && sd_bus_service_name_is_valid(name) > 0;
    if (ok)
        strcpy(owner, name);
    sd_bus_message_unref(reply);
    return ok;
}

static bool owner_number(sd_bus *bus, const char *member, const char *owner,
                         uint32_t expected, uint64_t deadline)
{
    sd_bus_message *reply = bus_query(bus, member, owner, deadline);
    uint32_t actual = 0;
    bool ok = reply && sd_bus_message_has_signature(reply, "u") > 0
        && sd_bus_message_read(reply, "u", &actual) > 0 && actual == expected;
    sd_bus_message_unref(reply);
    return ok;
}

static bool compositor_live(int fd)
{
    struct pollfd watch = {fd, POLLIN, 0};
    return fd >= 3 && poll(&watch, 1, 0) == 0;
}

static bool mode_is_current(sd_bus_message *reply, bool *current)
{
    if (sd_bus_message_enter_container(reply, 'a', "{sv}") <= 0)
        return false;
    *current = false;
    bool seen = false;
    unsigned properties = 0;
    int next;
    while ((next = sd_bus_message_enter_container(reply, 'e', "sv")) > 0) {
        const char *name;
        if (++properties > 32 || sd_bus_message_read(reply, "s", &name) <= 0)
            return false;
        if (strcmp(name, "is-current") == 0) {
            int enabled;
            if (seen || sd_bus_message_read(reply, "v", "b", &enabled) <= 0)
                return false;
            seen = true;
            *current = enabled;
        } else if (sd_bus_message_skip(reply, "v") <= 0) {
            return false;
        }
        if (sd_bus_message_exit_container(reply) < 0)
            return false;
    }
    return next == 0 && sd_bus_message_exit_container(reply) >= 0;
}

static bool stage_geometry(sd_bus_message *reply, const struct request *input, uint32_t *serial)
{
    const char *physical[4], *logical[4];
    if (sd_bus_message_has_signature(reply, "ua(" MONITOR ")a(" LOGICAL ")a{sv}") <= 0
        || sd_bus_message_read(reply, "u", serial) <= 0
        || sd_bus_message_enter_container(reply, 'a', "(" MONITOR ")") <= 0
        || sd_bus_message_enter_container(reply, 'r', MONITOR) <= 0
        || sd_bus_message_read(reply, "(ssss)", &physical[0], &physical[1],
                               &physical[2], &physical[3]) <= 0
        || sd_bus_message_enter_container(reply, 'a', "(" MODE ")") <= 0)
        return false;
    unsigned modes = 0, current_modes = 0;
    int next;
    while ((next = sd_bus_message_enter_container(reply, 'r', MODE)) > 0) {
        int32_t width, height;
        bool current;
        if (++modes > 256 || sd_bus_message_skip(reply, "s") <= 0
            || sd_bus_message_read(reply, "ii", &width, &height) <= 0
            || sd_bus_message_skip(reply, "ddad") <= 0 || !mode_is_current(reply, &current)
            || sd_bus_message_exit_container(reply) < 0)
            return false;
        if (current && (++current_modes != 1 || width != (int32_t)input->stage_width
                        || height != (int32_t)input->stage_height))
            return false;
    }
    int32_t x, y;
    double scale;
    uint32_t transform;
    int primary;
    if (next < 0 || current_modes != 1 || sd_bus_message_exit_container(reply) < 0
        || sd_bus_message_skip(reply, "a{sv}") <= 0
        || sd_bus_message_exit_container(reply) < 0 || sd_bus_message_exit_container(reply) < 0
        || sd_bus_message_enter_container(reply, 'a', "(" LOGICAL ")") <= 0
        || sd_bus_message_enter_container(reply, 'r', LOGICAL) <= 0
        || sd_bus_message_read(reply, "iidub", &x, &y, &scale, &transform, &primary) <= 0
        || x || y || scale != 1.0 || transform || !primary
        || sd_bus_message_enter_container(reply, 'a', "(ssss)") <= 0
        || sd_bus_message_read(reply, "(ssss)", &logical[0], &logical[1],
                               &logical[2], &logical[3]) <= 0
        || sd_bus_message_exit_container(reply) < 0
        || sd_bus_message_skip(reply, "a{sv}") <= 0
        || sd_bus_message_exit_container(reply) < 0 || sd_bus_message_exit_container(reply) < 0
        || sd_bus_message_skip(reply, "a{sv}") <= 0 || sd_bus_message_at_end(reply, 1) <= 0)
        return false;
    for (size_t n = 0; n < 4; n++)
        if (strcmp(physical[n], logical[n]) != 0)
            return false;
    return true;
}

static bool stage(sd_bus *bus, const struct request *input, int pidfd,
                   char owner[64], uint32_t *serial, uint64_t deadline)
{
    char display[64], after[64];
    if (!compositor_live(pidfd)
        || !owner_of(bus, SCREENCAST, owner, deadline)
        || !owner_of(bus, DISPLAY, display, deadline) || strcmp(owner, display) != 0
        || !owner_number(bus, "GetConnectionUnixProcessID", owner, input->pid, deadline)
        || !owner_number(bus, "GetConnectionUnixUser", owner, input->uid, deadline))
        return false;
    sd_bus_message *reply = query(bus, owner, "/org/gnome/Mutter/DisplayConfig",
                                  DISPLAY, "GetCurrentState", NULL, deadline);
    bool ok = reply && stage_geometry(reply, input, serial)
        && owner_of(bus, DISPLAY, after, deadline) && strcmp(owner, after) == 0
        && owner_of(bus, SCREENCAST, after, deadline) && strcmp(owner, after) == 0
        && compositor_live(pidfd);
    sd_bus_message_unref(reply);
    return ok;
}

static bool open_bus(sd_bus **bus, int *fd, uint64_t deadline)
{
    if (sd_bus_new(bus) < 0 || sd_bus_set_fd(*bus, *fd, *fd) < 0)
        return false;
    *fd = -1; /* The checked connected socket now belongs to sd-bus. */
    if (sd_bus_set_bus_client(*bus, 1) < 0 || sd_bus_negotiate_fds(*bus, 0) < 0
        || sd_bus_start(*bus) < 0)
        return false;
    while (remaining(deadline)) {
        int ready = sd_bus_is_ready(*bus);
        if (ready != 0)
            return ready > 0;
        int progress = sd_bus_process(*bus, NULL);
        if (progress < 0 || (!progress && sd_bus_wait(*bus, remaining(deadline)) < 0))
            return false;
    }
    return false;
}

static bool open_pipewire(struct pw_main_loop **loop, struct pw_context **context,
                          struct pw_core **core, int *fd)
{
    if (strcmp(pw_get_library_version(), "1.4.2") != 0)
        return false;
    pw_init(NULL, NULL);
    *loop = pw_main_loop_new(NULL);
    if (!*loop)
        return false;
    /* PipeWire 1.4.2's null config bypasses normal client config and drop-ins.
     * Load only the stock modules necessary for this fixed native consumer. */
    struct pw_properties *props = pw_properties_new(PW_KEY_CONFIG_NAME, "null",
                                                     "support.dbus", "false",
                                                     SPA_KEY_LOG_LEVEL, "0", NULL);
    if (!props)
        return false;
    *context = pw_context_new(pw_main_loop_get_loop(*loop), props, 0);
    if (!*context
        || pw_context_add_spa_lib(*context, "support.*", "support/libspa-support") < 0
        || !pw_context_load_module(*context, "libpipewire-module-protocol-native", NULL, NULL)
        || !pw_context_load_module(*context, "libpipewire-module-client-node", NULL, NULL)
        || !pw_context_load_module(*context, "libpipewire-module-adapter", NULL, NULL))
        return false;
    *core = pw_context_connect_fd(*context, *fd, NULL, 0);
    if (!*core)
        return false; /* Exit closes any FD the native connection didn't take. */
    *fd = -1;
    return true;
}

static bool send_result(bool crop, uint32_t serial, int fd)
{
    uint32_t result[] = {crop ? 2u : 1u, serial};
    struct iovec body = {result, sizeof(result)};
    union {
        struct cmsghdr aligned;
        unsigned char bytes[CMSG_SPACE(sizeof(fd))];
    } control = {0};
    struct msghdr message = {.msg_iov = &body, .msg_iovlen = 1};
    if (crop) {
        message.msg_control = control.bytes;
        message.msg_controllen = sizeof(control.bytes);
        struct cmsghdr *rights = CMSG_FIRSTHDR(&message);
        rights->cmsg_level = SOL_SOCKET;
        rights->cmsg_type = SCM_RIGHTS;
        rights->cmsg_len = CMSG_LEN(sizeof(fd));
        memcpy(CMSG_DATA(rights), &fd, sizeof(fd));
    }
    return sendmsg(STDIN_FILENO, &message, MSG_DONTWAIT | MSG_NOSIGNAL) == sizeof(result);
}

int main(int argc, char **argv)
{
    (void)argv;
    struct request input;
    int fds[3] = {-1, -1, -1};
    bool crop;
    if (argc != 1 || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
        || !read_request(&input, fds, &crop))
        return 1;

    sd_bus *bus = NULL, *sender = NULL;
    struct pw_main_loop *loop = NULL;
    struct pw_context *context = NULL;
    struct pw_core *core = NULL;
    studio_mutter_area *mutter = NULL;
    studio_pipewire_area *pipewire = NULL;
    struct studio_pipewire_area_frame frame = {.fd = -1};
    char owner[64], after[64];
    uint32_t serial = 0, end_serial = 0;
    int code = 1;
    if (!open_bus(&bus, &fds[0], input.frame_deadline)
        || !stage(bus, &input, fds[1], owner, &serial, input.frame_deadline))
        goto done;
    if (!crop) {
        code = 0;
        goto done;
    }
    if (serial != input.serial || !open_pipewire(&loop, &context, &core, &fds[2]))
        goto done;
    sender = sd_bus_ref(bus);
    if (studio_mutter_area_open(&sender, owner, input.frame_deadline, &mutter)
        != STUDIO_MUTTER_AREA_OK
        || studio_pipewire_area_open(&core, fds[1], input.pid, input.uid, input.gid,
                                     input.frame_deadline, &pipewire) != STUDIO_PIPEWIRE_AREA_OK)
        goto done;
    enum studio_area_snapshot_result result = studio_area_snapshot(
        mutter, pipewire, input.x, input.y, input.width, input.height,
        input.frame_deadline, input.stop_deadline, &frame);
    if (result == STUDIO_AREA_SNAPSHOT_RETIREMENT_UNVERIFIED)
        code = 2;
    if (result == STUDIO_AREA_SNAPSHOT_OK
        && stage(bus, &input, fds[1], after, &end_serial, input.stop_deadline)
        && strcmp(owner, after) == 0 && end_serial == serial)
        code = 0;

done:
    studio_pipewire_area_free(pipewire);
    if (core)
        pw_core_disconnect(core);
    if (context)
        pw_context_destroy(context);
    if (loop)
        pw_main_loop_destroy(loop);
    studio_mutter_area_free(mutter);
    sd_bus_close_unref(bus);
    if (!code && (!remaining(input.stop_deadline) || !send_result(crop, serial, frame.fd)))
        code = 1;
    if (frame.fd >= 3)
        close(frame.fd);
    return code;
}
