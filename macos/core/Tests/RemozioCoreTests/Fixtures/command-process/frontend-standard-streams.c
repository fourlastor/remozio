#include "RemozioFrontendTerminal.h"
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <util.h>

static void show(FILE *report, const char *name, int input, int output, int error) {
    fprintf(report, "%s %s\n", name, remozio_frontend_uses_calling_terminal(input, output, error) ? "terminal" : "pipes");
}

/* A closed stream must read as empty and discard output, also when the caller then opens a private pipe. */
static int closed_streams(FILE *report) {
    int errors = dup(STDERR_FILENO), private[2];
    char byte = 'x';
    if (errors < 0) return 20;
    close(STDIN_FILENO); close(STDOUT_FILENO); close(STDERR_FILENO);
    if (remozio_frontend_fill_closed_streams()) return 21;
    if (pipe(private) || fcntl(private[0], F_SETFL, O_NONBLOCK) || write(private[1], "p", 1) != 1) return 22;
    fprintf(report, "closed-input %s\n", read(STDIN_FILENO, &byte, 1) == 0 ? "empty" : "not-empty");
    ssize_t output = write(STDOUT_FILENO, "o", 1), error = write(STDERR_FILENO, "e", 1);
    ssize_t kept = read(private[0], &byte, 1);
    fprintf(report, "closed-output %s\n", output == 1 && error == 1 && kept == 1 && byte == 'p' &&
        read(private[0], &byte, 1) < 0 ? "discarded" : "not-discarded");
    dup2(errors, STDERR_FILENO);
    return 0;
}

static int open_streams_stay(FILE *report) {
    int ends[2];
    char byte = 0;
    if (pipe(ends) || dup2(ends[0], STDIN_FILENO) < 0 || write(ends[1], "i", 1) != 1) return 30;
    if (remozio_frontend_fill_closed_streams()) return 31;
    fprintf(report, "open-input %s\n", read(STDIN_FILENO, &byte, 1) == 1 && byte == 'i' ? "unchanged" : "changed");
    return 0;
}

int main(int count, char **arguments) {
    if (count == 2) {
        alarm(10);
        int copy = fcntl(STDOUT_FILENO, F_DUPFD, 10);
        FILE *report = copy < 0 ? NULL : fdopen(copy, "w");
        if (!report) return 19;
        int result = arguments[1][0] == 'c' ? closed_streams(report) : open_streams_stay(report);
        fclose(report);
        return result;
    }
    int master, slave, other_master, other_slave, ends[2], file = open("/dev/null", O_RDWR);
    if (file < 0 || pipe(ends) || openpty(&master, &slave, NULL, NULL, NULL) ||
        openpty(&other_master, &other_slave, NULL, NULL, NULL)) return 10;
    pid_t child = fork();
    if (child < 0) return 11;
    if (!child) {
        alarm(10);
        if (setsid() < 0) _exit(12);
        show(stdout, "no-calling-terminal", slave, slave, slave);
        if (ioctl(slave, TIOCSCTTY, 0)) _exit(13);
        show(stdout, "all-terminal", slave, slave, slave);
        show(stdout, "input-from-nothing", file, slave, slave);
        show(stdout, "output-to-file", slave, file, slave);
        show(stdout, "output-to-pipe", slave, ends[1], slave);
        show(stdout, "errors-to-pipe", slave, slave, ends[1]);
        show(stdout, "closed-output", slave, -1, slave);
        show(stdout, "all-pipes", ends[0], ends[1], ends[1]);
        show(stdout, "another-terminal", other_slave, other_slave, other_slave);
        fflush(stdout);
        _exit(0);
    }
    int status;
    if (waitpid(child, &status, 0) != child) return 14;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 15;
}
