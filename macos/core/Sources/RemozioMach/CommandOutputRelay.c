#include "include/RemozioCommandOutputRelay.h"
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

enum { source_fd = 0, destination_fd = 1, channel_fd = 3 };
static int system_error(void) { return errno ? errno : EIO; }
static void close_descriptor(int *value) { if (*value >= 0) { close(*value); *value = -1; } }

int remozio_output_relay_observe(pid_t pid, remozio_output_relay_caller_t *caller) {
    struct proc_bsdinfo info;
    errno = 0;
    if (pid <= 0 || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)) return pid <= 0 ? EINVAL : system_error();
    *caller = (remozio_output_relay_caller_t){.pid = pid, .parent = (pid_t)info.pbi_ppid,
        .start_seconds = info.pbi_start_tvsec, .start_microseconds = info.pbi_start_tvusec};
    return 0;
}

int remozio_output_relay_spawn(const char *path, int destination, uid_t uid, gid_t gid,
    const remozio_output_relay_caller_t *caller, pid_t *process, int *source, int *channel) {
    *process = -1; *source = -1; *channel = -1;
    if (path[0] != '/' || strnlen(path, PATH_MAX) >= PATH_MAX) return EINVAL;
    int stream[2] = {-1, -1}, control[2] = {-1, -1}, copies[3] = {-1, -1, -1}, error = 0, on = 1;
    posix_spawn_file_actions_t actions; posix_spawnattr_t attributes;
    bool actions_ready = false, attributes_ready = false;
    if (pipe(stream) || socketpair(AF_UNIX, SOCK_STREAM, 0, control)) { error = system_error(); goto cleanup; }
    for (int i = 0; i < 2; ++i)
        if (fcntl(stream[i], F_SETFD, FD_CLOEXEC) || fcntl(control[i], F_SETFD, FD_CLOEXEC)) { error = system_error(); goto cleanup; }
    if (fcntl(control[0], F_SETFL, O_NONBLOCK) ||
        setsockopt(control[0], SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on))) { error = system_error(); goto cleanup; }
    int originals[3] = {stream[0], destination, control[1]};
    const int places[3] = {source_fd, destination_fd, channel_fd};
    /* High copies first, so that no mapping overwrites the source of a later one. */
    for (int i = 0; i < 3; ++i)
        if ((copies[i] = fcntl(originals[i], F_DUPFD_CLOEXEC, 128)) < 0) { error = system_error(); goto cleanup; }
    if ((error = posix_spawn_file_actions_init(&actions))) goto cleanup;
    actions_ready = true;
    for (int i = 0; i < 3; ++i)
        if ((error = posix_spawn_file_actions_adddup2(&actions, copies[i], places[i]))) goto cleanup;
    if ((error = posix_spawnattr_init(&attributes))) goto cleanup;
    attributes_ready = true;
    sigset_t empty, defaults; sigemptyset(&empty); sigfillset(&defaults);
    /* A session of its own: no terminal signal of the caller and no end of a launchd job reaches the helper. */
    if ((error = posix_spawnattr_setsigmask(&attributes, &empty)) || (error = posix_spawnattr_setsigdefault(&attributes, &defaults)) ||
        (error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT |
            POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))) goto cleanup;
    char values[6][24];
    const uint64_t numbers[6] = {uid, gid, (uint64_t)caller->pid, (uint64_t)caller->parent, caller->start_seconds, caller->start_microseconds};
    for (int i = 0; i < 6; ++i) snprintf(values[i], sizeof(values[i]), "%llu", (unsigned long long)numbers[i]);
    char *arguments[] = {(char *)path, "--relay-output", values[0], values[1], values[2], values[3], values[4], values[5], NULL};
    char *environment[] = {NULL};
    error = posix_spawn(process, path, &actions, &attributes, arguments, environment);
    if (error) { *process = -1; goto cleanup; }
    *source = stream[1]; stream[1] = -1;
    *channel = control[0]; control[0] = -1;
cleanup:
    if (actions_ready) posix_spawn_file_actions_destroy(&actions);
    if (attributes_ready) posix_spawnattr_destroy(&attributes);
    for (int i = 0; i < 3; ++i) close_descriptor(&copies[i]);
    for (int i = 0; i < 2; ++i) { close_descriptor(&stream[i]); close_descriptor(&control[i]); }
    return error;
}

int remozio_output_relay_drop_rights(uid_t uid, gid_t gid) {
    if (!uid || uid == (uid_t)-1 || gid == (gid_t)-1) return EINVAL;
    if (setgroups(1, &gid) || setgid(gid) || setuid(uid)) return system_error();
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid || !setuid(0) || !seteuid(0)) return EPERM;
    return 0;
}

static bool is_gone(const remozio_output_relay_caller_t *caller) {
    remozio_output_relay_caller_t current;
    int error = remozio_output_relay_observe(caller->pid, &current);
    if (error) return error == ESRCH;
    return current.parent != caller->parent || current.start_seconds != caller->start_seconds ||
        current.start_microseconds != caller->start_microseconds;
}
/* A process closes its descriptors before it is gone, and a closed terminal ends the reader and the command line
 * one after the other. So a closed reader gets one second in which the caller can still go away. */
static bool goes_away(const remozio_output_relay_caller_t *caller) {
    for (int turn = 0; turn < 100; ++turn) {
        if (is_gone(caller)) return true;
        usleep(10000);
    }
    return is_gone(caller);
}
static int write_all(const unsigned char *bytes, size_t count) {
    while (count) {
        ssize_t written = write(destination_fd, bytes, count);
        if (written >= 0) { bytes += written; count -= (size_t)written; }
        else if (errno == EAGAIN) {
            /* The caller can share a nonblocking pipe. Its flags stay as they are. */
            struct pollfd item = {.fd = destination_fd, .events = POLLOUT};
            if (poll(&item, 1, -1) < 0 && errno != EINTR) return system_error();
        } else if (errno != EINTR) return system_error();
    }
    return 0;
}
int remozio_output_relay_run(const remozio_output_relay_caller_t *caller) {
    static unsigned char buffer[65536];
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return system_error();
    bool dropping = false, connected = true, ended = false;
    size_t remaining = 0;
    while (true) {
        struct pollfd items[2] = {{.fd = source_fd, .events = POLLIN}, {.fd = connected && !ended ? channel_fd : -1, .events = POLLIN}};
        if (poll(items, 2, -1) < 0) { if (errno == EINTR) continue; return system_error(); }
        if (items[1].revents) {
            unsigned char byte; int waiting = 0;
            ended = read(channel_fd, &byte, 1) == 1 && !ioctl(source_fd, FIONREAD, &waiting);
            if (ended) remaining = (size_t)waiting;
            else { close(channel_fd); connected = false; }
        }
        if (items[0].revents) {
            ssize_t received = read(source_fd, buffer, sizeof(buffer));
            if (received < 0 && errno != EINTR) return system_error();
            if (!received) return 0;
            if (received > 0) {
                if (!dropping && write_all(buffer, (size_t)received)) {
                    if (!goes_away(caller)) return 0;
                    dropping = true;
                }
                remaining -= (size_t)received < remaining ? (size_t)received : remaining;
            }
        }
        if (connected && ended && !remaining) {
            /* A program that the command left behind can still write, so the copy goes on without the channel. */
            (void)write(channel_fd, "", 1);
            close(channel_fd); connected = false;
        }
    }
}
