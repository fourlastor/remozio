# Resumable machine bootstrap

The explicit installer entry point prepares the machine store and fixed setup configuration.
It retains one installation identity across interrupted attempts.
It does not enroll an account, create a key, grant command access or register a service.

```mermaid
flowchart TD
    I[Explicit Root installer invocation] --> V[Verify protected bundle and current setup executable]
    V --> S{Retained bootstrap intent?}
    S -->|Missing| F[Require no retained startup, completion or machine directory]
    F --> N[Generate identities and publish private intent]
    S -->|Present| R[Decode and verify retained identities and release]
    N --> C{Completion record present?}
    R --> C
    C -->|No| P[Prepare files and resume the same machine store]
    P --> B[Retain matching inventory]
    C -->|Yes| E[Open existing store without initialization]
    E --> B
    B --> K[Verify and publish matching completion record]
    K --> O[Publish or retain fixed setup configuration]
    O --> D[Return file preparation evidence]
```

The production entry point requires real and effective Root identities.
The expected Team ID comes from the installer configuration, not the candidate manifest.
It checks the protected bundle, signed release, setup executable hash, security generation and actual executable path.
Those checks repeat at storage and publication boundaries.

The fixed bundle is `/Library/Application Support/Remozio/Applications/Remozio.app`.
The machine store is `/Library/Application Support/Remozio/Machine`.
The private files share the protected `/Library/Application Support/Remozio` parent:

| File | Meaning |
| --- | --- |
| `bootstrap-intent.cbor` | Frozen machine IDs, initial inventory, release digest and setup policy. |
| `bootstrap-complete.cbor` | The same intent, published after the matching inventory commits. |
| `setup.cbor` | Startup configuration for the bundled administrative host. |

A fresh attempt publishes the intent before creating the machine files.
An existing machine directory without that intent is refused.
A retry reads the retained IDs and verifies the same signed release.
It synchronizes the validated intent file before further storage writes.
Both bootstrap records use format version 1 and reject unknown versions or fields.
It never selects replacement IDs to make an existing store open.

Before completion, an empty store can initialize under the retained intent.
A known identity can resume the explicit inventory schema upgrade.
Unknown schema, corrupted data, conflicting inventory and another machine identity are refused.
The existing store initializer still requires an empty schema before creating tables.

After completion, bootstrap cannot create missing database files or initialize an empty replacement database.
Replays preserve enrolled account metadata and the current inventory revision.
A missing intent, conflicting marker or startup file without completion stops the operation.
The controller rechecks retained proof before each mutation.
Completion observed from another attempt also disables initialization and file preparation.
The completed phase cannot move backward during an attempt.
It holds the machine writer lease through completion and startup publication.

A lost commit acknowledgment leaves the connection unavailable.
A fresh attempt can read the committed inventory without replacing it.
A failed publication can retain its correct named file.
The existing exclusive publisher synchronizes and validates matching files on retry.
These records do not provide an independent witness against an entire matching backup restoration.

The bundled setup executable accepts `--bootstrap-installation PUBLISHER_TEAM_ID` for the installer operation.
Ordinary `--configuration` startup still reads existing state only.
The explicit operation grants no service health or command admission result.

Fifteen same-owner controls use actual private files and SQLite stores.
They cover every interruption stage, lost acknowledgment, schema recovery, changed release evidence, replaced parents and retained account metadata.
The public API and both app configurations reject an ordinary user before protected operations.
These controls do not prove privileged installation, power-loss recovery, native administrator consent or service activation.

The [initial package builder](macos-initial-package.md) now prepares a guarded archive candidate.
Its privileged installation, native resume and visible app behavior remain test gates in issue #363.
Account enrollment, dedicated service accounts, authority keys, runtime configuration and production registration also remain pending.
Do not treat this entry point as a complete first installation or a working Mac–Pixel flow.

## First-install diagnostics

The installer runs `--prepare-package` before payload installation. Its postinstall runs `--inspect-package`, conditionally `--bootstrap-installation`, then `--ensure-app-entry`. Each helper reports a stage and error type on stderr when it fails. Known POSIX, Security and SQLite errors can add a numeric code. Error payloads, descriptions, user paths and authorization data are excluded. The existing exit values still control the installer.

| Wait or bound | Where it applies |
| --- | --- |
| 2 seconds from the first inspection start, with 250 ms and 750 ms retry pauses | `ProtectedReleaseTreeInspection.inspectPackage`. Only a root ctime change qualifies for a retry. The initial walk has no deadline. The retry deadline applies to subsequent walks. Package inspection and entry creation use this check. |
| 1 second per busy SQLite operation | `PreparationIntentStore` configures `sqlite3_busy_timeout` after opening the database. Protected file and lease checks can also return busy immediately. |
| No Remozio deadline around signature checks | `SignedReleaseInspection` and `DynamicCodeValidation` call Security synchronously. A slow platform lookup can delay an installer helper. |
| No XPC reply wait or readiness poll in the installer helpers | The generated package script calls the helpers synchronously. App registration, the daemon listener and post-registration XPC run later. |
| 5 seconds on the daemon and up to 60 seconds on the app's normal Setup channel | The daemon's default slot timer starts after a client connection. `NativeMacSetupServiceDriver` passes 60 seconds to the ordinary app channel for a request. The status and recovery channel uses a separate 5-second timeout. These waits do not bound `--bootstrap-installation`. |
| 180 seconds for each installer invocation in the native package CI experiment | This is an outer test harness deadline, separate from the product installer script. The harness defaults to 120 seconds for its other subprocess calls. |

A signed proof VM took about 55 seconds to open the Setup listener after launchd started the daemon. The first-install report also recorded a failed attempt with DNS unavailable and a later successful bootstrap of about 57 seconds. These observations make cold signature validation a candidate. The failing installer stage and cause still need an offline reproduction. [Issue #1156](https://github.com/rock3r/remozio/issues/1156) [Cold-start observation](https://github.com/rock3r/remozio/issues/1156#issuecomment-7338508107)
