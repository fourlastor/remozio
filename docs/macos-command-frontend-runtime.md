# CLI signal and wait owner

The native owner belongs to one CLI process and its main thread.
The SwiftUI app does not create this owner.
It captures local signals and waits for the original execution channel and independent terminal descriptor.
It does not consume Mach messages, approve commands, or execute targets.

```mermaid
flowchart LR
    S[Local signal] --> H[Returning handler]
    H --> B[Atomic pending bits and latest job intent]
    H --> P[Nonblocking private wake pipe]
    P --> W[Main-thread wait]
    M[Original private Mach receive right] --> W
    T[Independent terminal descriptor] --> W
    W --> R[Serialized relay and signal reconciliation]
    R --> A[Authenticate original sender before consuming a message]
```

## Wait and cleanup

The owner allocates its own kqueue, wake pipe, and Mach port set.
Attachment rejects a receive right that already belongs to another set.
Destroying the owned set detaches its members without closing the borrowed source.

Level readiness preserves a second queued message after the first message is consumed.
The loop disables sources that the relay cannot currently consume.
A wake event does not replace sender authentication or shorten its validation budget.

The handler preserves errno and performs only signal-safe work.
Atomic bits preserve signals when the pipe is full.
Job intent and pending job bits share one atomic update.
Reading pending events preserves the last stop or continue intent without creating an idle wake loop.

Cleanup first retires the wake destination and restores the previous handlers.
It then waits for entered handlers before closing descriptors.
A failed cleanup preserves native resources for another attempt.
The CLI-only Swift wrapper reports failed cleanup and retains those resources until process exit.

A verified terminal result closes command controls before terminal restoration.
Signals during restoration do not replace that result.
Before a result arrives, a connection failure closes the original channel and retains the saved terminal settings.
The loop retries restoration after EINTR or EAGAIN, then returns the original error.
Other restoration failures produce a recovery message.

Transient restoration failure during local suspension preserves the admitted channel.
The loop retries before forwarding SIGTSTP or attempting the local stop.
It does not reactivate over retained raw settings.

```mermaid
flowchart TD
    A[Verified result or connection failure] --> B[Close original command channel]
    B --> C[Restore retained terminal settings]
    C -->|EINTR or EAGAIN| D[Wait with signal routes installed]
    D --> C
    C -->|Success| E[Return original result or error]
    C -->|Other failure| F[Report recovery requirement]
    F --> E
```

## Messages on stderr

The CLI writes its own messages to stderr. After the authority admits a command, it says where the request waits.

A message must not change the command. The runtime routes `SIGPIPE`, so a write to a pipe without a reader would cancel the command. The CLI therefore skips a message when `poll` reports such a pipe. It also blocks `SIGTTOU` during the write, so that a background job with `tostop` can write its message.

### Where a request goes

Root decides about once a second if new requests go to the phones or stay on this Mac. With wires 12 and 13 it tells the waiting caller the result in a `route` frame (tag 7, one unsigned number). These frames come before `opened`, in the same sequence, and never after it.

| Number | Meaning | Message |
|---|---|---|
| 1 | The phones | `Waiting for approval on your phone, for up to 5 minutes.` |
| 2 | "This Mac" is selected in Remozio | That the request stays on this Mac, why, and how to send it to the phone |
| 3 | The user is at this Mac | The same, with this reason |
| 4 | Someone uses this Mac through remote desktop | The same, with this reason |
| 5 | Remozio cannot tell if the user is at this Mac | The same, with this reason |

- Root sends the first route, and then only a change between the phones and this Mac. The CLI writes a short message for such a change.
- The CLI waits up to 1.5 seconds for the first route. After that, with an older authority, or for a number that it does not know, it writes the message about the phone.
- Root sends at most 8 routes for one request, and the caller's queue has 8 extra places for them. A stopped caller can therefore still receive its result. Later changes are not reported.
- A route is information only. It cannot approve, start or cancel a command.

## When the caller goes away

An approved command that has started continues when its caller goes away. `--on-disconnect terminate` changes this for one command.

| What happens | `continue` (default) | `terminate` |
|---|---|---|
| The caller is killed or crashes | The command continues | Root ends the command |
| The terminal closes (`SIGHUP`) | The CLI exits and does not forward the signal. The command continues | The CLI forwards the signal, as before |
| The caller goes away while the program in front waits for a key | Root sends `SIGHUP`, see below | Root ends the command |
| The caller goes away while the command is paused (Ctrl-Z) | Root resumes the command | Root ends the command |
| Ctrl-C or `SIGTERM` | The command gets the signal | The same |
| The caller goes away before the command starts | The command does not run | The same |

**A request that still waits for an answer.** Root ends it within about one second after the process that asked has ended, and records `requesterExited`. The phone then shows that the program that asked ended. Only the exit of the `remozio` process counts, as the kernel reports it. A paused `remozio`, or a crashed agent that leaves its `remozio` running, does not end the request.

Root also ends all waiting requests when the last phone is revoked, because nobody can answer them anymore.

**Cancel on the Mac.** While a request waits, the Remozio menu in the menu bar shows it with the name of the program that asked and its age. **Cancel Request** ends it, and Root records `userCancelled`.

- The menu shows only requests of the same user and the same login session. A request from an SSH session is on the phone, but not in the menu.
- Root takes the user and the login session from the kernel, for the process that asked and for the app. A request of another session gets the same answer as an unknown one.
- The menu never shows the command. The name comes from a path, so it is a hint and no proof. It is the same name that the phone shows.
- The menu shows at most 20 requests and says how many more wait.
- If an approval came first, the app says that the command may be running. Cancel never stops a command that has started.

**Programs that wait for a key.** A shell at its prompt, `vim`, `less` or `top` would wait forever, because nobody can press a key anymore. With `continue`, Root therefore looks at the command's private terminal after the caller is gone:

- **The program in front reads single keys** (canonical mode is off): Root sends it `SIGHUP`, as a closed terminal does. It sends the signal only after the same program stayed in this mode for 1 second, because a shell passes through the mode between two commands.
- **The program in front reads whole lines:** Root leaves it alone and keeps looking. A shell therefore finishes the command that it runs, and ends when its prompt is back.

The limits of this rule:

- Unsaved work in an open editor is lost.
- A working program with a full-screen interface also reads single keys, so it usually ends too.
- A program that ignores `SIGHUP` stays. It gets the signal once each time that it comes to the front and stays there.
- When the caller's own terminal already read single keys before the command started, the mode says nothing about the program. Root then sends no signal.
- Root resumes a paused command only once, when the caller goes away. A command that stops itself again later stays stopped.

Root records the real result when the command ends, so the phone and History show it. A command never runs twice.

The output has nowhere to go after the caller is gone:

- **Terminal mode:** Root reads the output and drops it. When the terminal closes, the command can also get an end of input.
- **Pipes and sockets:** a [small helper](macos-command-monitor.md#output-helper) copies the output to the caller. When the caller is gone, the helper drops the output. The caller is gone when the command line has ended, or when its parent has ended since the command line started.
- **Files:** the command writes to them directly, and this continues.

When only the reader closes, and the command line and its parent are still there, the command ends with `SIGPIPE`, as usual. So `remozio run yes | head -1` ends. It can take one second longer, because a crashed caller closes its pipe a moment before it is gone.

This has two limits:

- An agent that is still there, but closed its end of the pipe, does not count as gone. The command ends at its next write.
- When a shell between the agent and the command line stays alive after the agent crashed, the command line still has its parent. The command then also ends at its next write.

## Cooperative local stop

```mermaid
sequenceDiagram
    participant L as CLI loop
    participant T as Terminal lease
    participant N as Native signal owner
    participant K as Kernel
    L->>T: Restore saved settings
    T-->>L: Restoration succeeded
    L->>N: Observed local suspend; attempt cooperative stop
    N->>N: Reconcile entered handlers and latest recorded intent
    N->>K: Queue SIGTSTP on the masked main thread
    N->>N: Reconcile handlers again
    alt SIGCONT cancelled the intent
        N->>K: Temporarily ignore SIGTSTP to discard the pending stop
    end
    N->>K: Atomically unmask during a positive bounded wait
    Note over K: Ordinary SIGTSTP stops this process; SIGCONT resumes it
    K-->>N: Resume, interruption, or orphaned-group timeout
    N-->>L: Restore the returning route and previous mask
    L->>T: Recheck foreground before fresh activation
```

The local operation requires an observed suspend event.
The separate confirmed operation requires a fresh verified ordinary target stop, a local signal ticket, and an unexpired deadline.
A historical target job frame alone permits neither operation.
The caller must restore terminal settings successfully before calling it.
The operation uses SIGTSTP and preserves the kernel's orphaned-group behavior.
It does not force a SIGSTOP or change terminal foreground ownership.

SIGCONT can arrive before queuing, after queuing, or while a handler runs on another thread.
Recorded continuation cancels a stop queued after that continuation's handler returned.
Kernel continuation also cancels a pending stop.
Native cancellation restores the returning route immediately. It creates no synthetic continuation for the command.
A positive wait bounds signal delivery when the group is orphaned.
It does not limit time spent stopped or the command's runtime.
Cleanup is required after any operation failure.

## Evidence and remaining gates

The two native fixtures compile for arm64 macOS 26 and run in disposable unprivileged processes.
The local runtime is macOS 27.0.1; deployment-target compilation is not macOS 26 runtime evidence.

| Fixture | Measured behavior |
| --- | --- |
| Runtime owner | Two queued Mach messages, disabled-source idle, exact binary input, saturated signal pipe, and independent source lifetime |
| Handler teardown | An entered handler keeps its descriptor alive; actual descriptor reuse leaves the replacement pipe untouched |
| Cooperative stop | Three deterministic cross-thread continuation cases cancel the stop |
| Confirmed stop | Changed tickets, background ownership and expiry prevent a stale stop; actual queuing followed by expiry cancels the stop |
| Cancellation controls | Expiry or resize after queuing preserves the stop route and mask without producing a continuation event |
| Private PTY | Actual SIGTSTP follows restoration; background resume refuses activation; foreground resume copies new dimensions |
| Orphaned group | The operation returns and restores its route without forcing a stop or hanging |

Sixteen focused native and relay tests pass after the Swift wrapper compiles.
A temporary negative control removes only continuation reconciliation.
It fails at stage 45 because the worker stops after an earlier continuation; the fixture reaps that worker.
Production source remains unchanged by this control.

The Debug-only composed fixture uses anonymous Mach endpoints and the actual serialized frontend loop.
The runner supplies actual empty and non-UTF8 process arguments, including a non-UTF8 environment addition.
The fixture copies C argv, parses both command aliases, captures its cwd, and resolves its executable claim through the supplied PATH.
It authenticates the current unprivileged fixture code through internal test seams.
The release frontend still requires the configured Root identity.
No fixture executes the requested target, registers a service, or accesses an existing terminal.

| Composed case | Measured behavior |
| --- | --- |
| Pipes | Fresh binding after a verified busy refusal; one admission; original input remains unread; synthetic verified exit 13 |
| Signal | Actual SIGINT becomes an authenticated control; the disposable frontend exits through native SIGINT |
| Private PTY | Exact binary input and output, output-drained acknowledgement, saved settings restored, original flags preserved |
| Result cleanup | One injected EAGAIN and actual SIGINT preserve the verified exit result through a restoration retry |
| Connection cleanup | An injected channel error and restoration failures retain raw settings until cleanup succeeds; the original error survives |
| Suspension retry | An injected restoration failure preserves the admitted channel; authenticated SIGTSTP and SIGCONT complete before exit |
| Confirmed target sample | Explicit profile 10 and a fresh query drive actual SIGTSTP; background resume preserves settings; foreground resume sends new dimensions |
| Request route | Profile 13 sends "this Mac" and then "the phones"; the loop writes the reason once and then the short change message |
| Cancelled confirmation | Actual SIGWINCH invalidates the first ticket; another nonce-bound query on the original admission permits the eventual observed stop |

The three cleanup regressions failed before their loop fixes and pass afterward.
Their injected failures wrap a real private terminal lease.
They do not prove actual foreground-loss scheduling in the composed loop.
The separate native fixture checks real foreground transitions.

`scripts/run-macos-frontend-composition.py` runs these cases within `scripts/check.sh`.
It records runtime, deployment target, native statuses, and observations in `.build/command-frontend/evidence.json`.
It removes previous success evidence before each run.
The confirmed-stop supervisor owns and reaps its direct child on success and failure.
All terminals and process groups belong to the disposable fixture.
The outer timeout kills only its explicitly created process group.

The tests pause an entered handler. They do not establish every possible kernel scheduling interleaving.
Installed service discovery, composed real-target reconciliation, nested job behavior, physical shell recovery, and privileged phone approval remain separate gates.
The Xcode target now builds and embeds the CLI.
Its loop is still being verified with composed authenticated traffic and complete job-control and cleanup behavior.
Packaging checks exercise help and syntax refusal without submitting a command or activating a service.
