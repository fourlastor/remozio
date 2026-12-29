# Command frontend invocation

`CommandFrontendInvocation` copies the command frontend's C argv bytes into a canonical `CommandSubmission`.
The authenticated transport carries these untrusted claims.
It does not authenticate the caller, approve a command, or execute a target.

```mermaid
sequenceDiagram
    participant C as Calling shell or coding tool
    participant F as Frontend invocation capture
    participant R as Root capture and approval
    C->>F: C argv, configured defaults, directory and PATH
    F->>F: Copy raw bytes and parse options before --
    F->>F: Resolve a path claim without changing argv
    F-->>R: Canonical submission with handshake binding
    R->>R: Capture OS facts and effective environment
    Note over F,R: Installed frontend and service wiring remain required
```

## Argument boundary

The parser accepts both command names:

```sh
remozio run [options] -- executable [arguments...]
remozio sudo [options] -- executable [arguments...]
```

The required `--` ends frontend options. Every later argument belongs to the target.
Empty arguments, control characters and non-UTF-8 bytes remain unchanged.
No extra shell evaluates these bytes.
Shell operators outside the invocation remain in the calling shell.
For example, the calling shell opens the output file in `remozio sudo -- cmd > file`.
An explicit `remozio sudo -- /bin/sh -c 'cmd > file'` instead includes the redirection in the requested script.

| Option | Requested claim |
| --- | --- |
| `--pty` | Interactive PTY mode |
| `--pipes` | Separate stdin, stdout and stderr |
| `--uid DECIMAL` | Requested target UID; the default is zero |
| `--env NAME=VALUE` | Explicit environment addition; an empty value is valid |
| `--on-disconnect continue` | A started command continues when its caller goes away; this is the default |
| `--on-disconnect terminate` | A started command ends when its caller goes away |
| `--reason TEXT` | Unverified caller rationale |

Repeated options use their last value. Repeated environment names also use their last value.
Environment names are sorted by bytes for canonical encoding.
Environment values preserve raw bytes and any additional equals signs.
Only the rationale needs valid UTF-8 because its protocol field is text.
The parser gets the default I/O mode from the CLI. A command continues without its caller unless `--on-disconnect terminate` is there.
It does not inherit the process environment.
Root still selects the effective target and validates every requested environment addition before approval.

## Terminal mode or pipes

Without `--pty` or `--pipes`, the CLI chooses the mode once, before it sends the request.
The phone shows the mode that Root will use.

| Input, output and errors of the caller | Mode |
| --- | --- |
| All three are the caller's terminal | PTY |
| At least one is a pipe, a file, closed, or the terminal of another session | Pipes |

For example, `remozio sudo -- cmd > file` and `remozio sudo -- cmd | other` use pipes.
A coding agent without a terminal also gets pipes.
If the caller closed one of the three streams, the CLI first opens `/dev/null` in its place. The command then reads an empty input, and its output is dropped.
An option always wins over this rule. `--pty` without a calling terminal stops with status 78 before the request, and the message suggests `--pipes`.
The owner made this decision on 28 December 2026. It replaces the explicit PTY mode that the specification asks for.

`frontend.cbor` still contains a default I/O mode and a default disconnect behavior, because its format did not change. The CLI uses neither.

## Path claims and bounds

The frontend can copy its current directory with `getcwd` without Unicode conversion.
Absolute executable paths stay unchanged. Relative paths retain dot components and symlink names.
A bare executable name uses an explicitly supplied PATH.
Relative and empty PATH entries use the captured directory.
Lookup skips directories, files without execute bits and unusable path lengths.
It does not rewrite the original argv zero or claim that a selected file is immutable.

The Root capture retains filesystem identities and descriptors separately.
It must perform the final checks required by the accepted pathname execution contract.
The frontend path lookup grants no authority and cannot replace those checks.

C argv copying and parsing use configurable byte and item ceilings.
Terminating bytes count toward the copy budget, including for empty arguments.
Submission encoding applies the existing CBOR limits again.
No input stream is read, buffered, closed or changed by this code.

## Evidence and remaining work

Seventeen focused tests pass on macOS 27.0.1 with an arm64 macOS 26 deployment target.
They cover actual C pointers, raw-byte protocol round trips, option boundaries, configured defaults and filesystem lookup.
A real executable path also passes the existing filesystem capture and recheck.
The host filesystem rejected creation of a non-UTF-8 fixture filename.
A separate test verifies that a raw absolute path claim remains unchanged for Root validation.

This is invocation code, not an installed CLI executable.
[Pipe controls](macos-command-pipe-controls.md) now preserve separate stdio with negotiated signals and cancellation.
[Native job observations](macos-command-job-events.md) now have explicit PTY and pipe profiles.
The packaged frontend, service discovery and settings loading remain required.
[The native terminal lease](macos-frontend-terminal-lease.md) now captures and restores caller settings with foreground guards.
The CLI must integrate its signal loop and bind all controls to the original authenticated execution session.
Protected service activation, elevation-policy selection and physical end-to-end tests remain gates.
These tests do not prove macOS 26 runtime behavior.
