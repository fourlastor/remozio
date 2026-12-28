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

int main(void) {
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
