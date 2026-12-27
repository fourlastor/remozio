# Administrator authorization for Mac setup

`SetupAdministratorSession` owns one local Authorization Services reference.
The app creates it as an ordinary account and requests administrator authorization away from its UI executor.
macOS collects credentials. Remozio receives no password.

```mermaid
sequenceDiagram
    participant App
    participant macOS as Authorization Services
    participant Setup as Protected Root setup controller
    App->>Setup: Authenticate IPC endpoint
    App->>macOS: Request administrator rights
    macOS-->>App: Authorized reference or cancellation
    App->>macOS: Recheck rights and export external form
    App->>Setup: Typed operation and external form
    Setup->>Setup: Verify current signed caller invocation
    Setup->>macOS: Import form and check existing rights only
    macOS-->>Setup: Current rights or denial
    Setup->>Setup: Check operation scope and protected state
    Setup-->>App: Operation result
    App->>macOS: Destroy session rights
```

The native gate uses `system.privilege.admin`. It never changes the authorization database.
It accepts only a user-class rule with authenticated administrator membership, no session-owner shortcut, no shared rights and a positive timeout up to 300 seconds.
A different managed policy reports failure. The app must explain this condition; it must not replace the policy.
A zero timeout is incompatible with this existing-rights-only flow. It fails before the client requests a prompt.
A shorter positive timeout remains subject to the native rights check. No successful operation is promised from policy metadata alone.

The client may allow interaction and extend its rights only when the user requests authorization.
Export checks current rights without interaction or extension.
The Root gate first verifies the current XPC invocation and a non-Root caller.
It then imports the exact platform external form and checks existing rights without interaction, extension, partial rights or preauthorization.
It rechecks the policy after that check.

External forms are bearer credentials. They must travel only through an authenticated setup connection after the harmless handshake.
Do not log, persist, export or route them through the phone transport.
Keep the client session alive until the typed operation finishes. Close it afterwards to destroy its rights.
Cancellation remains distinct from denial. Session objects reject use after closure, credential changes or a fork.

For a standalone operation, Root checks current native rights immediately before the operation.
Root also checks the caller, the requested scope and the retained state before any write.
This includes repair. The administrator rule still has a maximum lifetime of 300 seconds.

## Compound Setup admission

The authenticated Setup connection can offer one ordered run after its handshake.
The offer binds the accepted account, command policy and file custody choices.
Root checks current native rights when it consumes that offer, then releases its imported reference.
The app destroys its reference after admission.
Root keeps the admitted scope in memory and reserves one slot for the installation.
The scope binds the verified user, process and audit session, the connection incarnation, owner and target identities, and protected installation and release state.
A later action must use that same scope and satisfy the existing checks at its operation boundary.
It does not reuse or extend the native rights.

Root uses a 10-minute monotonic deadline for ordinary Setup, measured from admission.
The first attended run finished in 131.5 seconds, leaving 468.5 seconds of margin at that observed time.
The retained-target run keeps its 35-minute deadline pending a separate attended measurement. [Attended result](https://github.com/rock3r/remozio/issues/1062#issuecomment-7285586193)
The run expires after 60 seconds while waiting for the next step. The idle timer stops while a phase runs and restarts when the worker returns after a verified result.
Root selects the next ordinary Setup phase from protected progress. It checks the admitted scope at operation boundaries.
A revoked run has no authority to start another effect. The owner keeps the slot until the worker finishes.
For a verified retained target, Root binds the offer to the retained frame and lends the existing admission to the v14 dispatcher.
The dispatcher returns the loan when its worker, leases and cleanup have settled. Only the run releases the installation reservation.
Repair still needs its own authorization.
Cancel, a console user change, policy or release drift, and service retirement revoke the scope.
The run also ends on connection interruption or invalidation. When an audit session ends, its process exits and the invalidated connection revokes the run.
At a step boundary, Root rechecks the authenticated peer and audit session on the same incarnation.
A restart starts with an empty slot. Screen lock alone does not change the console user.

The audit records admission, its deadline, phase results, and revocation with its cause.
It contains no external form, caller identifier, run identifier or credential.
Neither native authorization nor run admission creates a phone enrollment, account, command grant, file, service or network listener.

Six focused controls cover relaxed policy rejection, malformed forms, native uncredentialled references, unavailable exports, closure, ordinary-caller refusal and cancellation.
Omitting the helper rights check makes the native refusal control fail. Restoring it makes the complete focused suite pass.
The tests request no administrator rights and open no authentication prompt.
They prove refusal under the measured local policy, not successful administrator authorization or Root importer behavior.

The ordinary setup sheet shows the account, target users, policy and file custody choices before admission.
The app requests authorization once for each run if the installed release declares both run formats.
An older installed Setup uses the standalone controls.
The app reads the phase on a separate status connection and uses protected progress to confirm what finished.
An interrupted run can continue only after a new explicit authorization.
Record phase times, total time and observed prompts during the installed checks in #1062.
Interactive tests must cover real authorization and cancellation, expiry, session destruction, the Root importer and managed-policy failure.
They must also verify that one setup operation does not authorize an unrelated later operation.

Sources: [Authorization Services external forms](https://developer.apple.com/documentation/security/authorizationmakeexternalform(_:_:)) and [AuthorizationCopyRights](https://developer.apple.com/documentation/security/authorizationcopyrights(_:_:_:_:_:)).
