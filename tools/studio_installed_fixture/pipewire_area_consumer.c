/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "pipewire_area_consumer.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/magic.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>

#define USEC_PER_SEC UINT64_C(1000000)
#define MAX_GLOBALS 4096
#define MAX_WIDTH 512
#define MAX_HEIGHT 56
#define SOURCE_SEALS (F_SEAL_SEAL | F_SEAL_GROW | F_SEAL_SHRINK)

enum global_kind { CLIENT, NODE, PORT, LINK };

struct endpoints {
    uint32_t output, output_port, input, input_port;
};

struct global {
    uint32_t id;
    uint64_t serial;
    enum global_kind kind;
    bool live;
    union {
        struct { uint32_t pid, uid, gid; } credentials;
        uint32_t client;      /* NODE */
        struct { uint32_t node; bool output; } port;
        struct { struct endpoints ends; uint32_t client; } link;
    };
};

struct studio_pipewire_area {
    struct pw_core *core;
    struct pw_loop *loop;
    struct pw_registry *registry;
    struct pw_stream *stream;
    struct pw_proxy *link;
    struct spa_hook core_listener, registry_listener, stream_listener, link_listener;
    struct global globals[MAX_GLOBALS];
    size_t n_globals, baseline_count;
    uint64_t newest, baseline;
    const struct global *compositor, *source, *output, *consumer, *input, *edge;
    struct endpoints ends;
    uint32_t own_client, width, height, stride, bytes;
    pid_t pid;
    uid_t uid;
    gid_t gid;
    int pidfd;
    int sync_seq;
    bool synced, graph_bad, invalid;
    bool attempted, connecting, linking, retiring;
    bool seen_link, link_formatted, stream_formatted, armed;
    enum pw_link_state link_state;
    struct pw_buffer *loan;
};

static uint64_t remaining(uint64_t deadline)
{
    struct timespec stamp;
    if (clock_gettime(CLOCK_MONOTONIC, &stamp) < 0)
        return 0;
    uint64_t now = (uint64_t)stamp.tv_sec * USEC_PER_SEC + stamp.tv_nsec / 1000;
    return now < deadline && deadline - now <= 60 * USEC_PER_SEC ? deadline - now : 0;
}

static bool same_string(const char *actual, const char *expected)
{
    return actual && strcmp(actual, expected) == 0;
}

static uint64_t decimal(const char *value)
{
    uint64_t result = 0;
    if (!value || !*value || (value[0] == '0' && value[1]))
        return UINT64_MAX;
    for (size_t i = 0; value[i]; i++) {
        unsigned digit = (unsigned char)value[i] - '0';
        if (digit > 9 || result > (UINT64_MAX - digit) / 10)
            return UINT64_MAX;
        result = result * 10 + digit;
    }
    return result;
}

static const char *property(const struct spa_dict *dict, const char *key)
{
    return dict ? spa_dict_lookup(dict, key) : NULL;
}

static uint32_t number(const struct spa_dict *dict, const char *key)
{
    uint64_t value = decimal(property(dict, key));
    return value < PW_ID_ANY ? (uint32_t)value : PW_ID_ANY;
}

static bool object_id(uint32_t id)
{
    return id != PW_ID_CORE && id != PW_ID_ANY;
}

static struct global *live_global(studio_pipewire_area *area, uint32_t id)
{
    for (size_t i = area->n_globals; i > 0; i--) {
        struct global *item = &area->globals[i - 1];
        if (item->id == id)
            return item->live ? item : NULL;
    }
    return NULL;
}

static bool same_ends(struct endpoints a, struct endpoints b)
{
    return a.output == b.output && a.output_port == b.output_port
           && a.input == b.input && a.input_port == b.input_port;
}

static void global_added(void *data, uint32_t id, uint32_t permissions,
                         const char *type, uint32_t version, const struct spa_dict *props)
{
    studio_pipewire_area *area = data;
    (void)version;
    struct global item = {
        .id = id, .live = true, .serial = decimal(property(props, PW_KEY_OBJECT_SERIAL)),
    };
    if (same_string(type, PW_TYPE_INTERFACE_Client)) {
        item.kind = CLIENT;
        item.credentials.pid = number(props, PW_KEY_SEC_PID);
        item.credentials.uid = number(props, PW_KEY_SEC_UID);
        item.credentials.gid = number(props, PW_KEY_SEC_GID);
    } else if (same_string(type, PW_TYPE_INTERFACE_Node)) {
        item.kind = NODE;
        item.client = number(props, PW_KEY_CLIENT_ID);
    } else if (same_string(type, PW_TYPE_INTERFACE_Port)) {
        item.kind = PORT;
        item.port.node = number(props, PW_KEY_NODE_ID);
        const char *direction = property(props, PW_KEY_PORT_DIRECTION);
        item.port.output = same_string(direction, "out");
        if (!object_id(item.port.node) || (!item.port.output && !same_string(direction, "in")))
            area->graph_bad = true;
    } else if (same_string(type, PW_TYPE_INTERFACE_Link)) {
        item.kind = LINK;
        item.link.ends = (struct endpoints){
            number(props, PW_KEY_LINK_OUTPUT_NODE), number(props, PW_KEY_LINK_OUTPUT_PORT),
            number(props, PW_KEY_LINK_INPUT_NODE), number(props, PW_KEY_LINK_INPUT_PORT),
        };
        item.link.client = number(props, PW_KEY_CLIENT_ID);
        struct endpoints ends = item.link.ends;
        if (!object_id(ends.output) || !object_id(ends.output_port)
            || !object_id(ends.input) || !object_id(ends.input_port))
            area->graph_bad = true;
    } else {
        return;
    }
    if (area->graph_bad || area->n_globals == MAX_GLOBALS || !object_id(id)
        || !(permissions & PW_PERM_R) || item.serial == UINT64_MAX
        || live_global(area, id)) {
        area->graph_bad = true;
        return;
    }
    area->globals[area->n_globals++] = item;
    if (item.serial > area->newest)
        area->newest = item.serial;
}

static void global_removed(void *data, uint32_t id)
{
    studio_pipewire_area *area = data;
    struct global *item = live_global(area, id);
    if (item)
        item->live = false;
}

static const struct pw_registry_events registry_events = {
    PW_VERSION_REGISTRY_EVENTS,
    .global = global_added,
    .global_remove = global_removed,
};

static void core_done(void *data, uint32_t id, int seq)
{
    studio_pipewire_area *area = data;
    if (id == PW_ID_CORE && seq == area->sync_seq)
        area->synced = true;
}

static void core_error(void *data, uint32_t id, int seq, int res, const char *message)
{
    studio_pipewire_area *area = data;
    (void)seq;
    (void)message;
    /* Destroying our link/stream right after Mutter stops its source node
     * legitimately returns -ENOENT for the already-reaped server resource. */
    if (area->retiring && id == PW_ID_CORE && res == -ENOENT)
        return;
    area->invalid = true;
    if (id == PW_ID_CORE)
        area->graph_bad = true;
}

static const struct pw_core_events core_events = {
    PW_VERSION_CORE_EVENTS,
    .done = core_done,
    .error = core_error,
};

static bool pump(studio_pipewire_area *area, uint64_t deadline)
{
    uint64_t timeout = remaining(deadline);
    if (!timeout || area->graph_bad)
        return false;
    int res = pw_loop_iterate(area->loop, (int)((timeout + 999) / 1000));
    return res >= 0 || res == -EINTR;
}

static bool barrier(studio_pipewire_area *area, uint64_t deadline)
{
    if (!remaining(deadline) || area->graph_bad)
        return false;
    area->synced = false;
    area->sync_seq = pw_core_sync(area->core, PW_ID_CORE, 0);
    if (area->sync_seq < 0)
        return false;
    while (!area->synced && pump(area, deadline))
        continue;
    return area->synced && !area->graph_bad && remaining(deadline);
}

static bool compositor_alive(const studio_pipewire_area *area)
{
    struct pollfd watch = { .fd = area->pidfd, .events = POLLIN };
    return poll(&watch, 1, 0) == 0;
}

static bool pidfd_matches(const studio_pipewire_area *area)
{
    /* The caller supplies the original pidfd. Signal 0 checks its kernel
     * type and liveness; fdinfo joins it to the server's namespace PID.
     */
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/thread-self/fdinfo/%d", area->pidfd);
    if (syscall(SYS_pidfd_send_signal, area->pidfd, 0, NULL, 0) < 0)
        return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    struct statfs filesystem;
    ssize_t size = -1;
    if (fstatfs(fd, &filesystem) == 0 && filesystem.f_type == PROC_SUPER_MAGIC)
        size = read(fd, line, sizeof(line) - 1);
    close(fd);
    if (size <= 0 || size >= (ssize_t)sizeof(line) - 1)
        return false;
    line[size] = '\0';
    char *pid = strstr(line, "\nPid:\t");
    if (!pid)
        return false;
    pid += strlen("\nPid:\t");
    char *end = strchr(pid, '\n');
    if (!end)
        return false;
    *end = '\0';
    return decimal(pid) == (uint64_t)area->pid && compositor_alive(area);
}

static const struct global *sole_port(studio_pipewire_area *area,
                                      const struct global *node, bool output)
{
    const struct global *found = NULL;
    for (const struct global *item = node + 1; item < area->globals + area->n_globals; item++) {
        if (item->kind != PORT || item->port.node != node->id)
            continue;
        if (found || !item->live || item->port.output != output)
            return NULL;
        found = item;
    }
    return found;
}

static bool source_graph(studio_pipewire_area *area)
{
    return area->compositor && area->compositor->live && area->source && area->source->live
           && area->output && sole_port(area, area->source, true) == area->output
           && compositor_alive(area);
}

static bool exact_graph(studio_pipewire_area *area, const struct global *edge)
{
    if (area->graph_bad || area->invalid || !source_graph(area))
        return false;
    if (area->consumer && (!area->consumer->live || !area->input
                           || sole_port(area, area->consumer, false) != area->input))
        return false;
    if (edge && (!edge->live || edge->kind != LINK || edge->link.client != area->own_client
                 || !same_ends(edge->link.ends, area->ends)))
        return false;
    /* Preserve removals as well as additions. A transient competing Link can
     * invalidate a queued buffer even if it is gone at the next round trip.
     */
    for (const struct global *item = area->source + 1;
         item < area->globals + area->n_globals; item++) {
        if (item->kind != LINK || item == edge)
            continue;
        struct endpoints ends = item->link.ends;
        if (ends.output == area->source->id || ends.input == area->source->id
            || (area->consumer && item > area->consumer
                && (ends.output == area->consumer->id || ends.input == area->consumer->id)))
            return false;
    }
    return true;
}

static bool admit_source(studio_pipewire_area *area, uint32_t node)
{
    const struct global *source = live_global(area, node);
    if (!source || source->kind != NODE || source->serial <= area->baseline)
        return false;
    for (const struct global *item = area->globals + area->baseline_count; item < source; item++) {
        if (item->id == node)
            return false; /* The numeric D-Bus announcement cannot disambiguate reuse. */
    }
    /* The native server stamps the Node's owning client.id and its Client's
     * socket credentials. App identity/name claims are outside this join.
     */
    const struct global *owner = live_global(area, source->client);
    if (!owner || owner >= source || owner->kind != CLIENT
        || owner->credentials.pid != (uint32_t)area->pid
        || owner->credentials.uid != (uint32_t)area->uid
        || owner->credentials.gid != (uint32_t)area->gid
        || !compositor_alive(area))
        return false;
    area->compositor = owner;
    area->source = source;
    area->output = sole_port(area, source, true);
    return exact_graph(area, NULL);
}

static bool exact_format(const studio_pipewire_area *area, const struct spa_pod *pod)
{
    if (!pod || !spa_pod_is_object_type(pod, SPA_TYPE_OBJECT_Format))
        return false;
    const struct spa_pod_prop *prop;
    unsigned required = 0;
    SPA_POD_OBJECT_FOREACH((const struct spa_pod_object *)pod, prop) {
        const struct spa_pod *field = &prop->value;
        if (field->type == SPA_TYPE_Choice && prop->key != SPA_FORMAT_VIDEO_framerate
            && prop->key != SPA_FORMAT_VIDEO_maxFramerate) {
            if (!spa_pod_is_choice(field) || SPA_POD_CHOICE_TYPE(field) != SPA_CHOICE_None
                || !SPA_POD_CHOICE_N_VALUES(field) || (prop->flags & SPA_POD_PROP_FLAG_DONT_FIXATE))
                return false;
            field = SPA_POD_CHOICE_CHILD(field);
        }
        uint32_t value, expected;
        unsigned bit;
        struct spa_rectangle size;
        switch (prop->key) {
        case SPA_FORMAT_mediaType:
            bit = 1;
            expected = SPA_MEDIA_TYPE_video;
            break;
        case SPA_FORMAT_mediaSubtype:
            bit = 2;
            expected = SPA_MEDIA_SUBTYPE_raw;
            break;
        case SPA_FORMAT_VIDEO_format:
            bit = 4;
            expected = SPA_VIDEO_FORMAT_BGRx;
            break;
        case SPA_FORMAT_VIDEO_size:
            if ((required & 8) || spa_pod_get_rectangle(field, &size) < 0
                || size.width != area->width || size.height != area->height)
                return false;
            required |= 8;
            continue;
        case SPA_FORMAT_VIDEO_framerate:
        case SPA_FORMAT_VIDEO_maxFramerate:
            continue; /* Irrelevant to packed layout. */
        default:
            return false; /* Includes modifiers and interlace/multiview. */
        }
        if ((required & bit) || spa_pod_get_id(field, &value) < 0 || value != expected)
            return false;
        required |= bit;
    }
    return required == 15;
}

static void format_changed(void *data, uint32_t id, const struct spa_pod *param)
{
    studio_pipewire_area *area = data;
    if (id != SPA_PARAM_Format || area->retiring)
        return;
    if (!param && !area->stream_formatted)
        return;
    if (!exact_format(area, param) || area->loan) {
        area->invalid = true;
        return;
    }
    uint8_t space[256];
    struct spa_pod_builder builder = SPA_POD_BUILDER_INIT(space, sizeof(space));
    const struct spa_pod *buffers = spa_pod_builder_add_object(
        &builder, SPA_TYPE_OBJECT_ParamBuffers, SPA_PARAM_Buffers,
        SPA_PARAM_BUFFERS_buffers, SPA_POD_Int(2),
        SPA_PARAM_BUFFERS_blocks, SPA_POD_Int(1),
        SPA_PARAM_BUFFERS_size, SPA_POD_Int((int)area->bytes),
        SPA_PARAM_BUFFERS_stride, SPA_POD_Int((int)area->stride),
        SPA_PARAM_BUFFERS_dataType, SPA_POD_CHOICE_FLAGS_Int(1 << SPA_DATA_MemFd));
    area->stream_formatted = buffers && pw_stream_update_params(area->stream, &buffers, 1) >= 0;
    area->invalid |= !area->stream_formatted;
}

static void state_changed(void *data, enum pw_stream_state old,
                          enum pw_stream_state state, const char *error)
{
    studio_pipewire_area *area = data;
    (void)old;
    (void)error;
    if (!area->retiring && state <= PW_STREAM_STATE_UNCONNECTED)
        area->invalid = true;
}

static void process_buffer(void *data)
{
    studio_pipewire_area *area = data;
    struct pw_buffer *buffer = pw_stream_dequeue_buffer(area->stream);
    if (!buffer)
        return;
    if (area->armed && !area->invalid && !area->graph_bad && !area->loan) {
        area->loan = buffer;
        return;
    }
    if (pw_stream_queue_buffer(area->stream, buffer) < 0)
        area->invalid = true;
}

static void remove_buffer(void *data, struct pw_buffer *buffer)
{
    studio_pipewire_area *area = data;
    if (area->loan == buffer) {
        area->loan = NULL;
        area->invalid = true;
    }
}

static const struct pw_stream_events stream_events = {
    PW_VERSION_STREAM_EVENTS,
    .state_changed = state_changed,
    .param_changed = format_changed,
    .process = process_buffer,
    .remove_buffer = remove_buffer,
};

static bool connect_consumer(studio_pipewire_area *area, uint64_t deadline)
{
    if (getenv("PIPEWIRE_NODE") || getenv("PIPEWIRE_AUTOCONNECT") || getenv("PIPEWIRE_PROPS"))
        return false;
    struct pw_properties *props = pw_properties_new(PW_KEY_NODE_AUTOCONNECT, "false", NULL);
    if (!props)
        return false;
    area->stream = pw_stream_new(area->core, "studio-area-consumer", props);
    if (!area->stream)
        return false;
    pw_stream_add_listener(area->stream, &area->stream_listener, &stream_events, area);
    uint8_t space[256];
    struct spa_pod_builder builder = SPA_POD_BUILDER_INIT(space, sizeof(space));
    const struct spa_pod *format = spa_pod_builder_add_object(
        &builder, SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat,
        SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
        SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
        SPA_FORMAT_VIDEO_format, SPA_POD_Id(SPA_VIDEO_FORMAT_BGRx),
        SPA_FORMAT_VIDEO_size, SPA_POD_Rectangle(&SPA_RECTANGLE(area->width, area->height)));
    if (!format)
        return false;
    area->connecting = true;
    enum pw_stream_flags flags = PW_STREAM_FLAG_INACTIVE | PW_STREAM_FLAG_NO_CONVERT
                                 | PW_STREAM_FLAG_DONT_RECONNECT;
    int result = pw_stream_connect(area->stream, PW_DIRECTION_INPUT, PW_ID_ANY,
                                   flags, &format, 1);
    while (result >= 0 && pw_stream_get_state(area->stream, NULL) == PW_STREAM_STATE_CONNECTING
           && exact_graph(area, NULL) && pump(area, deadline))
        continue;
    if (!barrier(area, deadline))
        return false;
    uint32_t id = pw_stream_get_node_id(area->stream);
    const struct global *node = live_global(area, id);
    if (!node || node->kind != NODE || node <= area->source || node->client != area->own_client)
        return false;
    area->consumer = node;
    area->input = sole_port(area, node, false);
    const struct pw_properties *configured = pw_stream_get_properties(area->stream);
    return result >= 0 && configured
           && same_string(pw_properties_get(configured, PW_KEY_NODE_AUTOCONNECT), "false")
           && !pw_properties_get(configured, PW_KEY_TARGET_OBJECT)
           && !pw_properties_get(configured, "node.target")
           && pw_stream_get_state(area->stream, NULL) == PW_STREAM_STATE_PAUSED
           && exact_graph(area, NULL);
}

static void link_info(void *data, const struct pw_link_info *info)
{
    studio_pipewire_area *area = data;
    if (area->retiring)
        return;
    struct endpoints ends = {
        info->output_node_id, info->output_port_id, info->input_node_id, info->input_port_id,
    };
    if (!same_ends(ends, area->ends) || info->id != pw_proxy_get_bound_id(area->link)) {
        area->invalid = true;
        return;
    }
    if ((info->change_mask & PW_LINK_CHANGE_MASK_FORMAT)
        || (info->format && !area->link_formatted)) {
        if (info->format || area->link_formatted)
            area->invalid |= !exact_format(area, info->format)
                             || (area->loan && area->link_formatted);
        area->link_formatted = info->format && !area->invalid;
    }
    if (info->change_mask & PW_LINK_CHANGE_MASK_STATE) {
        area->invalid |= info->state < PW_LINK_STATE_INIT
                         || (area->loan && area->link_state == PW_LINK_STATE_ACTIVE
                             && info->state != PW_LINK_STATE_ACTIVE);
        area->link_state = info->state;
    }
    area->seen_link = true;
}

static const struct pw_link_events link_events = { PW_VERSION_LINK_EVENTS, .info = link_info };

static bool connect_link(studio_pipewire_area *area, uint64_t deadline)
{
    area->ends = (struct endpoints){
        area->source->id, area->output->id, area->consumer->id, area->input->id,
    };
    struct pw_properties *props = pw_properties_new(PW_KEY_OBJECT_LINGER, "false", NULL);
    if (!props)
        return false;
    bool built = pw_properties_setf(props, PW_KEY_LINK_OUTPUT_NODE, "%u", area->ends.output) >= 0
                 && pw_properties_setf(props, PW_KEY_LINK_OUTPUT_PORT, "%u",
                                       area->ends.output_port) >= 0
                 && pw_properties_setf(props, PW_KEY_LINK_INPUT_NODE, "%u", area->ends.input) >= 0
                 && pw_properties_setf(props, PW_KEY_LINK_INPUT_PORT, "%u",
                                       area->ends.input_port) >= 0;
    if (built) {
        area->linking = true;
        area->link = pw_core_create_object(area->core, "link-factory", PW_TYPE_INTERFACE_Link,
                                           PW_VERSION_LINK, &props->dict, 0);
    }
    pw_properties_free(props);
    if (!area->link)
        return false;
    int listened = pw_link_add_listener((struct pw_link *)area->link, &area->link_listener,
                                       &link_events, area);
    if (!barrier(area, deadline))
        return false;
    const struct global *edge = live_global(area, pw_proxy_get_bound_id(area->link));
    if (!edge || edge <= area->input || edge->kind != LINK)
        return false;
    /* The proxy owns this exact object even if its reported endpoints differ. */
    area->edge = edge;
    return listened >= 0 && area->seen_link && exact_graph(area, edge);
}

static bool active_link(studio_pipewire_area *area, uint64_t deadline)
{
    return remaining(deadline) && exact_graph(area, area->edge)
           && area->link_state == PW_LINK_STATE_ACTIVE
           && area->link_formatted && area->stream_formatted
           && pw_stream_get_state(area->stream, NULL) == PW_STREAM_STATE_STREAMING;
}

static int sealed_plane(studio_pipewire_area *area)
{
    const struct spa_buffer *buffer = area->loan->buffer;
    if (!buffer || buffer->n_datas != 1 || !buffer->datas)
        return -1;
    /* PipeWire adds Busy as buffer-ownership bookkeeping, not image metadata. */
    if (buffer->n_metas
        && (buffer->n_metas != 1 || !buffer->metas || buffer->metas[0].type != SPA_META_Busy
            || buffer->metas[0].size != sizeof(struct spa_meta_busy) || !buffer->metas[0].data))
        return -1;
    const struct spa_data *plane = buffer->datas;
    const struct spa_chunk *chunk = plane->chunk;
    if (!chunk || plane->type != SPA_DATA_MemFd || plane->fd < 3 || plane->fd > INT_MAX
        || !(plane->flags & SPA_DATA_FLAG_READABLE)
        || (plane->flags & ~(SPA_DATA_FLAG_READWRITE | SPA_DATA_FLAG_MAPPABLE))
        || plane->mapoffset || plane->maxsize != area->bytes || chunk->offset
        || chunk->size != area->bytes || chunk->stride != (int32_t)area->stride || chunk->flags)
        return -1;
    int fd = (int)plane->fd;
    struct stat st;
    int seals = fcntl(fd, F_GET_SEALS);
    int flags = fcntl(fd, F_GETFL);
    if (seals < 0 || (seals & SOURCE_SEALS) != SOURCE_SEALS || flags < 0
        || (flags & O_PATH) || ((flags & O_ACCMODE) != O_RDONLY
                                && (flags & O_ACCMODE) != O_RDWR)
        || fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_nlink || st.st_size != area->bytes)
        return -1;

    /* Never dereference spa_data.data or map the producer's plane. One
     * bounded read while the buffer is dequeued, then a private sealed copy.
     */
    int copy = memfd_create("studio-area-frame", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (copy < 0)
        return -1;
    uint8_t pixels[MAX_WIDTH * MAX_HEIGHT * 4];
    bool ok = copy >= 3 && fchmod(copy, 0600) == 0
              && pread(fd, pixels, area->bytes, 0) == (ssize_t)area->bytes
              && write(copy, pixels, area->bytes) == (ssize_t)area->bytes
              && fcntl(copy, F_ADD_SEALS, SOURCE_SEALS | F_SEAL_WRITE) == 0;
    explicit_bzero(pixels, area->bytes);
    if (ok)
        return copy;
    close(copy);
    return -1;
}

enum studio_pipewire_area_result studio_pipewire_area_open(
    struct pw_core **seat_core, int compositor_pidfd, pid_t pid, uid_t uid, gid_t gid,
    uint64_t deadline, studio_pipewire_area **out)
{
    struct pw_core *core = seat_core ? *seat_core : NULL;
    if (seat_core)
        *seat_core = NULL;
    if (out)
        *out = NULL;
    studio_pipewire_area *area = calloc(1, sizeof(*area));
    if (!area) {
        if (core)
            pw_core_disconnect(core);
        return STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED;
    }
    area->core = core;
    area->pidfd = -1;
    area->pid = pid;
    area->uid = uid;
    area->gid = gid;
    if (!out || !core || !remaining(deadline) || compositor_pidfd < 3 || pid <= 0
        || uid == (uid_t)-1 || gid == (gid_t)-1
        || (area->pidfd = fcntl(compositor_pidfd, F_DUPFD_CLOEXEC, 3)) < 0
        || !pidfd_matches(area))
        goto refuse;
    area->loop = pw_context_get_main_loop(pw_core_get_context(core));
    if (!area->loop)
        goto refuse;
    pw_loop_enter(area->loop);
    if (pw_core_add_listener(core, &area->core_listener, &core_events, area) < 0)
        goto refuse;
    area->registry = pw_core_get_registry(core, PW_VERSION_REGISTRY, 0);
    if (!area->registry
        || pw_registry_add_listener(area->registry, &area->registry_listener,
                                    &registry_events, area) < 0
        || !barrier(area, deadline) || area->invalid)
        goto refuse;
    struct pw_client *self = pw_core_get_client(core);
    if (!self)
        goto refuse;
    area->own_client = pw_proxy_get_bound_id((struct pw_proxy *)self);
    const struct global *client = live_global(area, area->own_client);
    if (!client || client->kind != CLIENT || !compositor_alive(area))
        goto refuse;
    area->baseline = area->newest;
    area->baseline_count = area->n_globals;
    *out = area;
    return STUDIO_PIPEWIRE_AREA_OK;

refuse:
    studio_pipewire_area_free(area);
    return STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED;
}

enum studio_pipewire_area_result studio_pipewire_area_capture(
    studio_pipewire_area *area, uint32_t node, uint32_t width, uint32_t height,
    uint64_t deadline, struct studio_pipewire_area_frame *out)
{
    if (out)
        *out = (struct studio_pipewire_area_frame){ .fd = -1 };
    if (!area || area->attempted || area->retiring)
        return STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED;
    area->attempted = true;
    if (!out || !object_id(node) || width < 1 || width > MAX_WIDTH
        || height < 1 || height > MAX_HEIGHT)
        return STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED;
    area->width = width;
    area->height = height;
    area->stride = width * 4;
    area->bytes = area->stride * height;
    if (!barrier(area, deadline) || !admit_source(area, node)
        || !connect_consumer(area, deadline) || !connect_link(area, deadline)
        || pw_stream_set_active(area->stream, true) < 0)
        return STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED;
    /* Hold even the first loan from an otherwise static scene. No image is
     * read until the controlling loop sees both format and activation readback.
     */
    area->armed = true;
    while ((!area->loan || !active_link(area, deadline))
           && exact_graph(area, area->edge) && pump(area, deadline))
        continue;

    int copy = -1;
    if (area->loan && barrier(area, deadline) && area->loan && active_link(area, deadline))
        copy = sealed_plane(area);
    area->armed = false;
    if (area->loan && pw_stream_queue_buffer(area->stream, area->loan) < 0)
        area->invalid = true;
    area->loan = NULL;
    if (pw_stream_set_active(area->stream, false) < 0)
        area->invalid = true;
    if (copy < 0)
        return STUDIO_PIPEWIRE_AREA_FRAME_UNVERIFIED;
    if (!barrier(area, deadline) || !exact_graph(area, area->edge)) {
        close(copy);
        return STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED;
    }
    *out = (struct studio_pipewire_area_frame){
        .fd = copy, .node = area->source->id, .serial = area->source->serial,
    };
    return STUDIO_PIPEWIRE_AREA_OK;
}

static void destroy_consumer(studio_pipewire_area *area)
{
    area->armed = false;
    if (area->link) {
        pw_proxy_destroy(area->link);
        area->link = NULL;
    }
    if (area->stream) {
        pw_stream_destroy(area->stream);
        area->stream = NULL;
    }
}

static bool removed(const struct global *object)
{
    return object && !object->live;
}

struct studio_pipewire_area_retirement studio_pipewire_area_retire(
    studio_pipewire_area *area, uint64_t deadline)
{
    struct studio_pipewire_area_retirement outcome = { 0 };
    if (!area || area->retiring)
        return outcome;
    area->retiring = true;
    destroy_consumer(area);
    if (!area->connecting)
        outcome.consumer = STUDIO_PIPEWIRE_AREA_NOT_CREATED;
    while (barrier(area, deadline)) {
        if (removed(area->source) && removed(area->output))
            outcome.source = STUDIO_PIPEWIRE_AREA_RETIRED;
        if (removed(area->consumer) && removed(area->input)
            && (!area->linking || removed(area->edge)))
            outcome.consumer = STUDIO_PIPEWIRE_AREA_RETIRED;
        bool source_pending = area->source && area->output
                              && outcome.source == STUDIO_PIPEWIRE_AREA_UNVERIFIED;
        bool consumer_pending = area->consumer && area->input && (!area->linking || area->edge)
                                && outcome.consumer == STUDIO_PIPEWIRE_AREA_UNVERIFIED;
        if ((!source_pending && !consumer_pending) || !pump(area, deadline))
            break;
    }
    return outcome;
}

void studio_pipewire_area_free(studio_pipewire_area *area)
{
    if (!area)
        return;
    area->retiring = true;
    destroy_consumer(area);
    if (area->registry)
        pw_proxy_destroy((struct pw_proxy *)area->registry);
    if (area->core)
        pw_core_disconnect(area->core);
    if (area->loop)
        pw_loop_leave(area->loop);
    if (area->pidfd >= 0)
        close(area->pidfd);
    free(area);
}
