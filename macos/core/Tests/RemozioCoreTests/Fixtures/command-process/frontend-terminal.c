#include "RemozioFrontendTerminal.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <util.h>

/* Only the check is replaced. The raced tcsetattr still reaches the real kernel. */
int fixture_fake_foreground;

enum {
    phase_timeout_ms = 5000,
    injected_timeout_ms = 50,
    /* Three phase waits and time to report the result and reap the target. */
    watchdog_timeout_ms = 20000,
};
enum fixture_phase {
    session_setup, target_setup, first_stop, second_stop, target_exit, complete,
    target_setpgid, target_sigaction, target_sigprocmask, target_start, target_dup2,
    target_get_flags, target_tcgetattr, target_open_alias, target_open_terminal,
};
enum fixture_injection { no_injection, second_stop_timeout, fail_target_setpgid, fail_target_sigaction };
enum { target_setpgid_status = 30, target_sigaction_status = 29 };
struct fixture_report {
    enum fixture_phase phase;
    int error_number;
    int target_reaped;
    int target_failure_status;
};
struct report_reader {
    struct fixture_report latest, target_failure, pending;
    size_t received;
};
static const char *phase_name(enum fixture_phase phase) {
    switch (phase) {
        case session_setup: return "sessionSetup";
        case target_setup: return "targetSetup";
        case first_stop: return "firstStop";
        case second_stop: return "secondStop";
        case target_exit: return "targetExit";
        case complete: return "complete";
        case target_setpgid: return "targetSetpgid";
        case target_sigaction: return "targetSigaction";
        case target_sigprocmask: return "targetSigprocmask";
        case target_start: return "targetStart";
        case target_dup2: return "targetDup2";
        case target_get_flags: return "targetGetFlags";
        case target_tcgetattr: return "targetTcgetattr";
        case target_open_alias: return "targetOpenAlias";
        case target_open_terminal: return "targetOpenTerminal";
    }
    return "unknown";
}
static void send_report(int fd, struct fixture_report report) {
    ssize_t count;
    do { count = write(fd, &report, sizeof(report)); } while (count < 0 && errno == EINTR);
}
static void read_reports(int fd, struct report_reader *reader) {
    for (;;) {
        char *destination = (char *)&reader->pending + reader->received;
        ssize_t count = read(fd, destination, sizeof(reader->pending) - reader->received);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return;
        reader->received += (size_t)count;
        if (reader->received == sizeof(reader->pending)) {
            if (reader->pending.target_failure_status) reader->target_failure = reader->pending;
            else reader->latest = reader->pending;
            reader->received = 0;
        }
    }
}
static volatile sig_atomic_t saw_ttou;
static void receive_ttou(int number) { if (number == SIGTTOU) saw_ttou = 1; }
static int route_ttou(int flags) {
    struct sigaction action = {0};
    action.sa_handler = receive_ttou; action.sa_flags = flags;
    sigemptyset(&action.sa_mask);
    return sigaction(SIGTTOU, &action, NULL);
}
static long now(void) {
    struct timespec value; clock_gettime(CLOCK_MONOTONIC, &value);
    return value.tv_sec * 1000 + value.tv_nsec / 1000000;
}
static pid_t wait_owned(pid_t child, int *status, int flags, int timeout_ms) {
    long deadline = now() + timeout_ms;
    while (now() < deadline) {
        pid_t result = waitpid(child, status, flags | WNOHANG);
        if (result > 0 || (result < 0 && errno != EINTR)) return result;
        usleep(1000);
    }
    return 0;
}
static bool same(const struct termios *a, const struct termios *b) {
    return a->c_iflag == b->c_iflag && a->c_oflag == b->c_oflag && a->c_cflag == b->c_cflag &&
        (a->c_lflag & ~PENDIN) == (b->c_lflag & ~PENDIN) && a->c_ispeed == b->c_ispeed &&
        a->c_ospeed == b->c_ospeed && !memcmp(a->c_cc, b->c_cc, sizeof(a->c_cc));
}
static int signal_guards(remozio_frontend_terminal_t *terminal) {
    sigset_t blocked; sigemptyset(&blocked); sigaddset(&blocked, SIGTTOU);
    if (signal(SIGTTOU, SIG_IGN) == SIG_ERR || remozio_frontend_terminal_activate(terminal) != ENOTSUP) return 20;
    if (signal(SIGTTOU, SIG_DFL) == SIG_ERR || remozio_frontend_terminal_activate(terminal) != ENOTSUP) return 21;
    if (route_ttou(SA_RESTART) || remozio_frontend_terminal_activate(terminal) != ENOTSUP) return 22;
    if (route_ttou(0) || sigprocmask(SIG_BLOCK, &blocked, NULL) ||
        remozio_frontend_terminal_activate(terminal) != ENOTSUP) return 23;
    if (sigprocmask(SIG_UNBLOCK, &blocked, NULL) || remozio_frontend_terminal_needs_restore(terminal)) return 24;
    return 0;
}
static int report_target_failure(int fd, enum fixture_phase phase, int status, int error_number) {
    send_report(fd, (struct fixture_report){.phase = phase, .error_number = error_number, .target_failure_status = status});
    return status;
}
static int report_early_target_failure(int fd, int start, enum fixture_phase phase, int status, int error_number) {
    report_target_failure(fd, phase, status, error_number);
    /* Keep the start reader open until the supervisor has finished setup. */
    char byte;
    ssize_t count;
    do { count = read(start, &byte, 1); } while (count < 0 && errno == EINTR);
    return status;
}
static int target(int slave, int start, const char *mode, int report_fd, enum fixture_injection injection) {
    if (injection == fail_target_setpgid) {
        return report_early_target_failure(report_fd, start, target_setpgid, target_setpgid_status, EPERM);
    }
    if (setpgid(0, 0)) return report_early_target_failure(report_fd, start, target_setpgid, target_setpgid_status, errno);
    if (injection == fail_target_sigaction) {
        return report_early_target_failure(report_fd, start, target_sigaction, target_sigaction_status, EINVAL);
    }
    if (route_ttou(0)) return report_early_target_failure(report_fd, start, target_sigaction, target_sigaction_status, errno);
    sigset_t unblocked; sigemptyset(&unblocked); sigaddset(&unblocked, SIGTTOU);
    if (sigprocmask(SIG_UNBLOCK, &unblocked, NULL)) {
        return report_early_target_failure(report_fd, start, target_sigprocmask, 31, errno);
    }
    char byte;
    ssize_t received = read(start, &byte, 1);
    if (received != 1) return report_target_failure(report_fd, target_start, 32, received < 0 ? errno : 0);
    close(start);
    for (int i = 0; i < 3; ++i) {
        if (dup2(slave, i) < 0) return report_target_failure(report_fd, target_dup2, 33, errno);
    }
    int original_flags = fcntl(slave, F_GETFL);
    if (original_flags < 0) return report_target_failure(report_fd, target_get_flags, 34, errno);
    struct termios original;
    if (tcgetattr(slave, &original)) return report_target_failure(report_fd, target_tcgetattr, 34, errno);
    remozio_frontend_terminal_t *terminal = NULL;
    int source = !strcmp(mode, "terminal-alias") ? open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY) : 0;
    if (source < 0) return report_target_failure(report_fd, target_open_alias, 35, errno);
    int open_error = remozio_frontend_terminal_open(source, &terminal);
    if (open_error || !terminal) return report_target_failure(report_fd, target_open_terminal, 35, open_error);
    close(report_fd);
    if (source != 0) close(source);
    if (remozio_frontend_terminal_needs_restore(terminal) || remozio_frontend_terminal_restore(terminal)) return 36;
    for (int i = 0; i < 3; ++i) if (fcntl(i, F_GETFL) != original_flags) return 37;
    struct termios seen;
    if (tcgetattr(slave, &seen) || !same(&original, &seen)) return 38;
    if (!strcmp(mode, "signal-guards")) { int error = signal_guards(terminal); if (error) return error; }
    if (!strcmp(mode, "fork-owner")) {
        pid_t child = fork(); if (child < 0) return 39;
        if (!child) {
            bool rejected = remozio_frontend_terminal_activate(terminal) == EPERM &&
                remozio_frontend_terminal_restore(terminal) == EPERM && remozio_frontend_terminal_close(terminal) == EPERM;
            remozio_frontend_terminal_abandon(terminal); _exit(rejected ? 0 : 40);
        }
        int status; pid_t result = wait_owned(child, &status, 0, phase_timeout_ms);
        if (result != child) {
            if (!result) { kill(child, SIGKILL); do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR); }
            return 41;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status)) return 42;
    }
    if (!strcmp(mode, "source-reuse")) {
        int descriptors[2]; if (pipe(descriptors)) return 43;
        for (int i = 0; i < 3; ++i) if (dup2(descriptors[0], i) < 0) return 44;
        close(descriptors[0]); close(descriptors[1]);
    }
    if (remozio_frontend_terminal_activate(terminal) || !remozio_frontend_terminal_needs_restore(terminal) ||
        remozio_frontend_terminal_activate(terminal) != EALREADY) return 45;
    if (tcgetattr(slave, &seen) || (seen.c_lflag & (ICANON | ECHO | ISIG))) return 46;
    if (fcntl(slave, F_GETFL) != original_flags || remozio_frontend_terminal_restore(terminal) ||
        remozio_frontend_terminal_needs_restore(terminal)) return 47;
    if (raise(SIGSTOP)) return 48;

    if (!strcmp(mode, "background")) {
        if (remozio_frontend_terminal_activate(terminal) != EAGAIN ||
            remozio_frontend_terminal_needs_restore(terminal)) return 49;
    } else if (!strcmp(mode, "kernel-race")) {
        fixture_fake_foreground = 1;
        int error = remozio_frontend_terminal_activate(terminal);
        fixture_fake_foreground = 0;
        if (error != EINTR || !saw_ttou || !remozio_frontend_terminal_needs_restore(terminal)) return 50;
        if (remozio_frontend_terminal_close(terminal) != EAGAIN ||
            !remozio_frontend_terminal_needs_restore(terminal)) return 51;
    } else {
        if (remozio_frontend_terminal_activate(terminal) || remozio_frontend_terminal_restore(terminal)) return 52;
    }
    if (raise(SIGSTOP)) return 53;
    if (!strcmp(mode, "kernel-race")) {
        if (remozio_frontend_terminal_restore(terminal)) return 54;
    } else if (!strcmp(mode, "background")) {
        if (remozio_frontend_terminal_activate(terminal) || remozio_frontend_terminal_restore(terminal)) return 55;
    }
    struct pollfd readiness = {.fd = slave, .events = POLLIN};
    if (poll(&readiness, 1, 1000) != 1) return 56;
    char pending[10];
    if (read(slave, pending, sizeof(pending)) != sizeof(pending) || memcmp(pending, "untouched\n", sizeof(pending))) return 57;
    if (fcntl(slave, F_GETFL) != original_flags || remozio_frontend_terminal_close(terminal)) return 58;
    close(slave);
    return 0;
}
static int supervise(int slave, const char *mode, int report_fd, enum fixture_injection injection,
                     struct fixture_report *report) {
    /* The private fixture shell changes foreground groups. The product never does. */
    if (setsid() < 0 || ioctl(slave, TIOCSCTTY, 0) || signal(SIGTTOU, SIG_IGN) == SIG_ERR) {
        report->error_number = errno;
        return 60;
    }
    report->phase = target_setup;
    send_report(report_fd, *report);
    int start[2];
    if (pipe(start)) { report->error_number = errno; return 61; }
    struct termios original, fresh, seen;
    if (tcgetattr(slave, &original)) { report->error_number = errno; return 62; }
    int flags = fcntl(slave, F_GETFL);
    pid_t child = fork();
    if (child < 0) { report->error_number = errno; return 63; }
    if (!child) { close(start[1]); _exit(target(slave, start[0], mode, report_fd, injection)); }
    close(start[0]);
    bool owned = true;
    int status = 0, error = 0;
    if ((setpgid(child, child) < 0 && errno != EACCES) || tcsetpgrp(slave, child) || write(start[1], "S", 1) != 1) {
        error = 64;
        report->error_number = errno;
    }
    close(start[1]);
    bool inject_timeout = injection == second_stop_timeout;
    for (int phase = 0; !error && phase < 2; ++phase) {
        report->phase = phase ? second_stop : first_stop;
        send_report(report_fd, *report);
        int timeout = phase && inject_timeout ? injected_timeout_ms : phase_timeout_ms;
        pid_t result = wait_owned(child, &status, WUNTRACED, timeout);
        if (result < 0) { owned = false; error = 65; report->error_number = errno; break; }
        if (result == 0) { error = 66; report->error_number = ETIMEDOUT; break; }
        if (!WIFSTOPPED(status)) {
            report->target_reaped = WIFEXITED(status) || WIFSIGNALED(status);
            owned = !report->target_reaped;
            error = WIFEXITED(status) ? WEXITSTATUS(status) : 67;
            if (!error) error = 68;
            break;
        }
        if (WSTOPSIG(status) != SIGSTOP) { error = 69; break; }
        if (tcgetattr(slave, &seen)) { error = 70; report->error_number = errno; break; }
        if (!same(phase ? &fresh : &original, &seen)) { error = 70; break; }
        int seen_flags = fcntl(slave, F_GETFL);
        if (seen_flags < 0) { error = 70; report->error_number = errno; break; }
        if (seen_flags != flags) { error = 70; break; }
        if (!phase) {
            fresh = original; fresh.c_cc[VERASE] = original.c_cc[VERASE] == 127 ? 8 : 127;
            if (tcsetattr(slave, TCSANOW, &fresh)) { error = 71; report->error_number = errno; break; }
            if ((!strcmp(mode, "background") || !strcmp(mode, "kernel-race")) && tcsetpgrp(slave, getpgrp())) {
                error = 72; report->error_number = errno; break;
            }
            /* Keeping the target at the first stop makes the next wait time out. */
            if (inject_timeout) continue;
        } else if (tcsetpgrp(slave, child)) { error = 73; report->error_number = errno; break; }
        if (kill(child, SIGCONT)) { error = 74; report->error_number = errno; break; }
    }
    if (!error) {
        report->phase = target_exit;
        send_report(report_fd, *report);
        pid_t result = wait_owned(child, &status, 0, phase_timeout_ms);
        if (result == child) {
            owned = false; report->target_reaped = true;
            error = WIFEXITED(status) ? WEXITSTATUS(status) : 75;
        } else if (result < 0) {
            owned = false; error = 76; report->error_number = errno;
        } else { error = 77; report->error_number = ETIMEDOUT; }
    }
    if (owned) {
        kill(child, SIGKILL);
        pid_t result;
        do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
        report->target_reaped = result == child;
    }
    if (!error) report->phase = complete;
    close(slave);
    return error;
}
int main(int argc, char **argv) {
    enum fixture_injection injection = no_injection;
    if (argc == 3 && !strcmp(argv[1], "terminal-alias")) {
        if (!strcmp(argv[2], "--inject-second-stop-timeout")) injection = second_stop_timeout;
        else if (!strcmp(argv[2], "--fail-target-setpgid")) injection = fail_target_setpgid;
        else if (!strcmp(argv[2], "--fail-target-sigaction")) injection = fail_target_sigaction;
    }
    if ((argc != 2 && injection == no_injection) || getuid() == 0 || signal(SIGCHLD, SIG_DFL) == SIG_ERR) return 2;
    remozio_frontend_terminal_t *invalid = NULL;
    if (remozio_frontend_terminal_open(-1, &invalid) != EBADF || invalid) return 3;
    int descriptors[2]; if (pipe(descriptors)) return 4;
    if (remozio_frontend_terminal_open(descriptors[0], &invalid) != ENOTTY || invalid) return 5;
    close(descriptors[0]); close(descriptors[1]);
    int master, slave; if (openpty(&master, &slave, NULL, NULL, NULL)) return 6;
    if (write(master, "untouched\n", 10) != 10) return 7;
    int channel[2]; if (pipe(channel)) return 8;
    int master_flags = fcntl(master, F_GETFL), channel_flags = fcntl(channel[0], F_GETFL);
    if (master_flags < 0 || channel_flags < 0 || fcntl(master, F_SETFL, master_flags | O_NONBLOCK) ||
        fcntl(channel[0], F_SETFL, channel_flags | O_NONBLOCK)) return 8;
    pid_t child = fork(); if (child < 0) return 8;
    if (!child) {
        close(master); close(channel[0]);
        struct fixture_report report = {.phase = session_setup};
        int result = supervise(slave, argv[1], channel[1], injection, &report);
        send_report(channel[1], report);
        _exit(result);
    }
    close(channel[1]);
    close(slave);
    struct report_reader reports = {.latest.phase = session_setup};
    int status = 0, error = 0, error_number = 0;
    pid_t result = 0;
    long deadline = now() + watchdog_timeout_ms;
    do {
        char ignored[256];
        while (now() < deadline && read(master, ignored, sizeof(ignored)) > 0) {}
        read_reports(channel[0], &reports);
        do { result = waitpid(child, &status, WNOHANG); } while (result < 0 && errno == EINTR);
        if (result != 0) break;
        usleep(1000);
    } while (now() < deadline);
    if (result == child) error = WIFEXITED(status) ? WEXITSTATUS(status) : 9;
    else if (result < 0) { error = 10; error_number = errno; }
    else {
        error = 11; error_number = ETIMEDOUT;
        close(master); master = -1;
        kill(child, SIGKILL);
        do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    }
    read_reports(channel[0], &reports);
    close(channel[0]);
    if (master >= 0) close(master);
    printf("{\"failure\":%d,\"mode\":\"%s\",\"phase\":\"%s\",\"errno\":%d,"
           "\"sessionOwnerReaped\":%s,\"targetReaped\":%s,\"targetSetupFailure\":", error, argv[1],
        phase_name(reports.latest.phase), error_number ? error_number : reports.latest.error_number,
        result == child ? "true" : "false", reports.latest.target_reaped ? "true" : "false");
    struct fixture_report failure = reports.target_failure;
    if (failure.target_failure_status) {
        printf("{\"status\":%d,\"phase\":\"%s\",\"errno\":%d}",
            failure.target_failure_status, phase_name(failure.phase), failure.error_number);
    } else {
        fputs("null", stdout);
    }
    puts("}");
    return error;
}
