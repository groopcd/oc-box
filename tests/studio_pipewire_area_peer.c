/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "pipewire_area_consumer.h"

#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>

enum { WIDTH = 23, HEIGHT = 11, STRIDE = WIDTH * 4, BYTES = STRIDE * HEIGHT };

struct connection {
    struct pw_main_loop *main;
    struct pw_context *context;
    struct pw_core *core;
};

struct producer {
    struct pw_stream *stream;
    bool padded, incomplete, unsealed;
    unsigned frames;
};

static uint64_t now(void)
{
    struct timespec stamp;
    assert(clock_gettime(CLOCK_MONOTONIC, &stamp) == 0);
    return (uint64_t)stamp.tv_sec * 1000000 + stamp.tv_nsec / 1000;
}

static void connect_socket(struct connection *connection, const char *path)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    assert(strlen(path) < sizeof(address.sun_path));
    strcpy(address.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 3);
    assert(connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0);
    connection->main = pw_main_loop_new(NULL);
    assert(connection->main);
    connection->context = pw_context_new(pw_main_loop_get_loop(connection->main), NULL, 0);
    assert(connection->context);
    connection->core = pw_context_connect_fd(connection->context, fd, NULL, 0);
    assert(connection->core);
}

static void disconnect(struct connection *connection)
{
    if (connection->core)
        pw_core_disconnect(connection->core);
    pw_context_destroy(connection->context);
    pw_main_loop_destroy(connection->main);
}

static void format(void *data, uint32_t id, const struct spa_pod *format)
{
    if (id != SPA_PARAM_Format || !format)
        return;
    struct producer *producer = data;
    uint8_t space[256];
    struct spa_pod_builder builder = SPA_POD_BUILDER_INIT(space, sizeof(space));
    const struct spa_pod *buffers = spa_pod_builder_add_object(
        &builder, SPA_TYPE_OBJECT_ParamBuffers, SPA_PARAM_Buffers,
        SPA_PARAM_BUFFERS_buffers, SPA_POD_CHOICE_RANGE_Int(2, 2, 16),
        SPA_PARAM_BUFFERS_blocks, SPA_POD_Int(1),
        SPA_PARAM_BUFFERS_dataType, SPA_POD_CHOICE_FLAGS_Int(1 << SPA_DATA_MemFd));
    assert(buffers && pw_stream_update_params(producer->stream, &buffers, 1) >= 0);
}

static void allocate(void *data, struct pw_buffer *buffer)
{
    struct producer *producer = data;
    assert(buffer->buffer && buffer->buffer->n_datas == 1);
    struct spa_data *plane = buffer->buffer->datas;
    assert(plane->type & (1 << SPA_DATA_MemFd));
    int fd = memfd_create("studio-synthetic-area", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(fd >= 3 && ftruncate(fd, BYTES) == 0);
    if (!producer->unsealed)
        assert(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0);
    plane->type = SPA_DATA_MemFd;
    plane->fd = fd;
    plane->flags = SPA_DATA_FLAG_READWRITE;
    plane->mapoffset = 0;
    plane->maxsize = BYTES;
    plane->chunk->stride = producer->padded ? STRIDE + 4 : STRIDE;
}

static void deallocate(void *data, struct pw_buffer *buffer)
{
    (void)data;
    int fd = (int)buffer->buffer->datas[0].fd;
    assert(fd >= 3 && close(fd) == 0);
}

static const struct pw_stream_events events = {
    PW_VERSION_STREAM_EVENTS,
    .param_changed = format,
    .add_buffer = allocate,
    .remove_buffer = deallocate,
};

static void payload(uint8_t *bytes)
{
    for (int i = 0; i < BYTES; i++)
        bytes[i] = (uint8_t)(i * 11);
}

static void emit_frame(struct producer *producer)
{
    struct pw_buffer *buffer = pw_stream_dequeue_buffer(producer->stream);
    if (!buffer)
        return;
    struct spa_data *plane = buffer->buffer->datas;
    uint8_t bytes[BYTES];
    payload(bytes);
    assert(pwrite((int)plane->fd, bytes, sizeof(bytes), 0) == sizeof(bytes));
    plane->chunk->offset = 0;
    plane->chunk->size = producer->incomplete ? BYTES - STRIDE : BYTES;
    plane->chunk->flags = 0;
    assert(pw_stream_queue_buffer(producer->stream, buffer) >= 0);
    producer->frames++;
}

struct sync_reply {
    int seq;
    bool done;
};

static void done(void *data, uint32_t id, int seq)
{
    struct sync_reply *reply = data;
    if (id == PW_ID_CORE && seq == reply->seq)
        reply->done = true;
}

static void produce(const char *path, const char *test, int commands, int replies)
{
    char command;
    assert(read(commands, &command, 1) == 1 && command == 's');
    pw_init(NULL, NULL);
    struct connection connection;
    connect_socket(&connection, path);
    struct pw_loop *loop = pw_main_loop_get_loop(connection.main);
    pw_loop_enter(loop);

    if (strcmp(test, "credential") == 0) {
        struct pw_properties *props = pw_properties_new(NULL, NULL);
        assert(props && pw_properties_setf(props, PW_KEY_SEC_PID, "%d", getppid()) >= 0);
        assert(pw_properties_setf(props, PW_KEY_APP_PROCESS_ID, "%d", getppid()) >= 0);
        assert(pw_core_update_properties(connection.core, &props->dict) >= 0);
        pw_properties_free(props);
    }
    struct producer producer = {
        .padded = strcmp(test, "stride") == 0,
        .incomplete = strcmp(test, "short") == 0,
        .unsealed = strcmp(test, "unsealed") == 0,
    };
    producer.stream = pw_stream_new(connection.core, "synthetic-area-source", NULL);
    assert(producer.stream);
    struct spa_hook listener;
    pw_stream_add_listener(producer.stream, &listener, &events, &producer);
    uint8_t space[256];
    struct spa_pod_builder builder = SPA_POD_BUILDER_INIT(space, sizeof(space));
    struct spa_pod_frame object;
    spa_pod_builder_push_object(&builder, &object, SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat);
    spa_pod_builder_add(&builder,
        SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
        SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
        SPA_FORMAT_VIDEO_format, SPA_POD_Id(SPA_VIDEO_FORMAT_BGRx),
        SPA_FORMAT_VIDEO_size, SPA_POD_Rectangle(&SPA_RECTANGLE(WIDTH, HEIGHT)),
        SPA_FORMAT_VIDEO_framerate, SPA_POD_Fraction(&SPA_FRACTION(0, 1)),
        0);
    if (strcmp(test, "modifier") == 0)
        spa_pod_builder_add(&builder, SPA_FORMAT_VIDEO_modifier, SPA_POD_Long(0), 0);
    const struct spa_pod *param = spa_pod_builder_pop(&builder, &object);
    assert(param && pw_stream_connect(producer.stream, PW_DIRECTION_OUTPUT, PW_ID_ANY,
                                     PW_STREAM_FLAG_DRIVER | PW_STREAM_FLAG_ALLOC_BUFFERS,
                                     &param, 1) >= 0);
    while (pw_stream_get_state(producer.stream, NULL) != PW_STREAM_STATE_PAUSED)
        assert(pw_loop_iterate(loop, 10) >= 0);
    uint32_t node = pw_stream_get_node_id(producer.stream);
    struct pw_stream *other = NULL;
    struct pw_proxy *edge = NULL;
    bool transient = strcmp(test, "transient-link") == 0;
    if (transient || strcmp(test, "linked") == 0) {
        /* An inactive unrelated consumer is enough to invalidate the source. */
        other = pw_stream_new(connection.core, "competing-synthetic-consumer", NULL);
        assert(other && pw_stream_connect(other, PW_DIRECTION_INPUT, PW_ID_ANY,
                                          PW_STREAM_FLAG_INACTIVE, &param, 1) >= 0);
        while (pw_stream_get_state(other, NULL) != PW_STREAM_STATE_PAUSED)
            assert(pw_loop_iterate(loop, 10) >= 0);
        struct pw_properties *ends = pw_properties_new(PW_KEY_OBJECT_LINGER, "false", NULL);
        assert(ends && pw_properties_setf(ends, PW_KEY_LINK_OUTPUT_NODE, "%u", node) >= 0);
        assert(pw_properties_setf(ends, PW_KEY_LINK_INPUT_NODE, "%u",
                                  pw_stream_get_node_id(other)) >= 0);
        edge = pw_core_create_object(connection.core, "link-factory", PW_TYPE_INTERFACE_Link,
                                     PW_VERSION_LINK, &ends->dict, 0);
        pw_properties_free(ends);
        assert(edge);
        while (pw_proxy_get_bound_id(edge) == PW_ID_ANY)
            assert(pw_loop_iterate(loop, 10) >= 0);
        if (transient) {
            pw_proxy_destroy(edge);
            pw_stream_destroy(other);
            edge = NULL;
            other = NULL;
            /* Confirm removal was processed before announcing the source. */
            const struct pw_core_events sync_events = { PW_VERSION_CORE_EVENTS, .done = done };
            struct sync_reply reply = { 0 };
            struct spa_hook sync_listener;
            assert(pw_core_add_listener(connection.core, &sync_listener, &sync_events, &reply) >= 0);
            reply.seq = pw_core_sync(connection.core, PW_ID_CORE, 0);
            assert(reply.seq >= 0);
            while (!reply.done)
                assert(pw_loop_iterate(loop, 10) >= 0);
            spa_hook_remove(&sync_listener);
        }
    }
    assert(node > 0 && node != PW_ID_ANY && write(replies, &node, sizeof(node)) == sizeof(node));

    bool single = strcmp(test, "single") == 0;
    struct pollfd poller = { .fd = commands, .events = POLLIN };
    while (poll(&poller, 1, 0) == 0) {
        assert(pw_loop_iterate(loop, 5) >= 0);
        if ((!single || !producer.frames)
            && pw_stream_get_state(producer.stream, NULL) == PW_STREAM_STATE_STREAMING)
            emit_frame(&producer);
    }
    assert(read(commands, &command, 1) == 1 && command == 'e');
    if (edge)
        pw_proxy_destroy(edge);
    if (other)
        pw_stream_destroy(other);
    pw_stream_destroy(producer.stream);
    for (int i = 0; i < 10; i++)
        assert(pw_loop_iterate(loop, 5) >= 0);
    assert(write(replies, &producer.frames, sizeof(producer.frames)) == sizeof(producer.frames));
    pw_loop_leave(loop);
    disconnect(&connection);
    pw_deinit();
    _exit(0);
}

static uint32_t start_source(int commands, int replies)
{
    uint32_t node;
    assert(write(commands, "s", 1) == 1);
    assert(read(replies, &node, sizeof(node)) == sizeof(node));
    return node;
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    const char *path = argv[1], *test = argv[2];
    int commands[2], replies[2];
    assert(pipe2(commands, O_CLOEXEC) == 0 && pipe2(replies, O_CLOEXEC) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(commands[1]);
        close(replies[0]);
        produce(path, test, commands[0], replies[1]);
    }
    close(commands[0]);
    close(replies[1]);
    bool stale = strcmp(test, "stale") == 0;
    bool linger = strcmp(test, "linger") == 0;
    bool bad_pid = strcmp(test, "credential") == 0;
    bool bad_plane = strcmp(test, "stride") == 0 || strcmp(test, "short") == 0
                     || strcmp(test, "unsealed") == 0;
    bool wrong_size = strcmp(test, "size") == 0, modifier = strcmp(test, "modifier") == 0;
    bool linked = strcmp(test, "linked") == 0 || strcmp(test, "transient-link") == 0;
    uint32_t node = stale ? start_source(commands[1], replies[0]) : 0;
    pw_init(NULL, NULL);
    struct connection connection;
    connect_socket(&connection, path);
    pid_t pinned = bad_pid ? getpid() : child;
    int pidfd = (int)syscall(SYS_pidfd_open, pinned, 0);
    assert(pidfd >= 3);
    studio_pipewire_area *area;
    assert(studio_pipewire_area_open(&connection.core, pidfd, pinned, getuid(), getgid(),
                                     now() + 1000000, &area) == STUDIO_PIPEWIRE_AREA_OK);
    close(pidfd);
    if (!stale)
        node = start_source(commands[1], replies[0]);

    struct studio_pipewire_area_frame frame;
    enum studio_pipewire_area_result result = studio_pipewire_area_capture(
        area, node, WIDTH + (wrong_size ? 1 : 0), HEIGHT, now() + 1000000, &frame);
    if (stale || bad_pid || linked) {
        assert(result == STUDIO_PIPEWIRE_AREA_SOURCE_UNVERIFIED && frame.fd == -1);
    } else if (bad_plane || wrong_size || modifier) {
        assert(result != STUDIO_PIPEWIRE_AREA_OK && frame.fd == -1);
    } else {
        uint8_t bytes[BYTES], expected[BYTES];
        assert(result == STUDIO_PIPEWIRE_AREA_OK && frame.fd >= 3);
        assert(frame.node == node && frame.serial);
        assert(fcntl(frame.fd, F_GETFD) == FD_CLOEXEC);
        assert(fcntl(frame.fd, F_GET_SEALS) == (F_SEAL_SEAL | F_SEAL_SHRINK |
                                                F_SEAL_GROW | F_SEAL_WRITE));
        assert(pread(frame.fd, bytes, sizeof(bytes), 0) == sizeof(bytes));
        payload(expected);
        assert(memcmp(bytes, expected, sizeof(bytes)) == 0);
        close(frame.fd);
    }

    if (!linger)
        assert(write(commands[1], "e", 1) == 1);
    struct studio_pipewire_area_retirement retired = studio_pipewire_area_retire(
        area, now() + (linger ? 500000 : 2000000));
    if (stale || bad_pid) {
        assert(retired.source == STUDIO_PIPEWIRE_AREA_UNVERIFIED);
        assert(retired.consumer == STUDIO_PIPEWIRE_AREA_NOT_CREATED);
    } else {
        assert(retired.source == (linger ? STUDIO_PIPEWIRE_AREA_UNVERIFIED
                                         : STUDIO_PIPEWIRE_AREA_RETIRED));
        assert(retired.consumer == (linked ? STUDIO_PIPEWIRE_AREA_NOT_CREATED
                                           : STUDIO_PIPEWIRE_AREA_RETIRED));
    }
    if (linger)
        assert(write(commands[1], "e", 1) == 1);
    unsigned frames = 0;
    assert(read(replies[0], &frames, sizeof(frames)) == sizeof(frames));
    if (stale || bad_pid || wrong_size || linked || modifier)
        assert(frames == 0);
    else if (strcmp(test, "single") == 0)
        assert(frames == 1);
    else
        assert(frames > 0);
    int status;
    assert(waitpid(child, &status, 0) == child && status == 0);
    studio_pipewire_area_free(area);
    disconnect(&connection);
    pw_deinit();
}
