#ifndef REMOZIO_COMMAND_OUTPUT_RELAY_H
#define REMOZIO_COMMAND_OUTPUT_RELAY_H
#include <stdint.h>
#include <sys/types.h>
/* Keeps one output stream of a command open after its reader is gone (#1439).
 * command -> private pipe -> this helper process -> original pipe or socket of the caller
 * A closed reader ends the helper, and then the command gets SIGPIPE as usual. But when the command line is gone,
 * or its parent has ended, the helper drops the output and the command continues. */
typedef struct {
    pid_t pid;
    pid_t parent; /* The parent that the command line had when it asked. A command line of launchd has 1 from the start. */
    uint64_t start_seconds, start_microseconds;
} remozio_output_relay_caller_t;

/* Reads the current parent and start time. The caller must hold evidence that the process is still the original one. */
int remozio_output_relay_observe(pid_t pid, remozio_output_relay_caller_t * _Nonnull caller);

/* Root side. The path must name the verified monitor helper. Borrows the destination and does not change its flags.
 * The caller owns the results: it closes the source after the command has its copy, waits for the process, and uses
 * the channel to ask for the report. One byte to the helper means that the command ended. The helper answers with
 * one byte when everything that the command wrote before has left, or closes the channel when it ends. */
int remozio_output_relay_spawn(const char * _Nonnull path, int destination, uid_t uid, gid_t gid,
    const remozio_output_relay_caller_t * _Nonnull caller, pid_t * _Nonnull process, int * _Nonnull source, int * _Nonnull channel);

/* Helper side. Gives up root for good, with the given group as the only one. */
int remozio_output_relay_drop_rights(uid_t uid, gid_t gid);
/* Copies descriptor 0 to descriptor 1 until the private pipe ends. Descriptor 3 is the channel. */
int remozio_output_relay_run(const remozio_output_relay_caller_t * _Nonnull caller);
#endif
