# Android audit ownership

The application reserves one audit cache for each enrollment incarnation.
The owner verifies every reply before it stores signed evidence.
Network and file work run outside the enrollment mutex.
The same mutex checks current enrollment before it accepts a reply.

Removal and replacement cancel and join the affected owner before the enrollment change commits.
Uncertain cleanup blocks that scope. Other Mac scopes remain independent.
The history reader uses an immutable owned snapshot when a cache is open.
It does not open a second writer or erase unreadable history.

Histories stay separate by Mac, account and authenticated Root key.
Legacy migration copies verified evidence into a separately owned archive.
It preserves the legacy file. An unrecognized Root cannot supply migration authority.

The foreground host owns bounded sync rounds for active enrollments.
Opening history starts a round for each Mac. Refresh starts another one. Continue resumes a paused round.
While history stays open, a new request on a Mac, or a request that reaches a recorded state, also starts a round for that Mac.
The Mac commits the event before it sends that state, so the round can read it. Nothing polls.
Changes during a round cause at most one more round. A paused round still waits for Continue.
A journal that fell during a round is read once more before the screen reports a problem.
Leaving history drops a round that waits. Events without a request need a refresh or a new visit.
So does a request that the phone could not read or had no room for.
Busy clicks do not queue duplicate work. Leaving the foreground joins active streams.
Saved response and completion times use the phone clock.
They do not prove current Mac presence, trust or action authority.

A finished request opens the same short record from Requests and from history. In history, so does an approved one whose result is not known yet.
It has the outcome, whether the command ran, the Mac, the phone that answered and the times. It never has the command or the program that asked.
Requests builds it from the signed status, which has no time for the answer. History builds it from the events of the request.
A time that is not known has no line. History also opens the technical details of each event.

Saved work limits apply to the next round.
Saving limits does not start a sync or delete retained evidence.
The host advertises audit transport only after it verifies actual Root support.

## Qualification

This slice compiled and passed the automated local gate through verified source-bound stage receipts.
The gate covers 40 native stages and 1,265 portable methods.
It also covers 4,300 Core methods with one expected skip and 361 Python methods with 24 expected skips.
Reused results keep their original source and terminal receipts.
Native peers compiled before their interoperability tests.

Five Android instrumentation methods cover Settings, large-font navigation, details dismissal and native accessibility nodes.
The visual record retains 57 inspected component renders.
The current unsigned release APK matches the earlier artifact byte for byte.
The retained renders qualify component appearance, not background work or installed delivery.

Android Keystore, AtomicFile failure behavior and lifecycle behavior on a physical phone remain unqualified.
Installed Root, caller validation, real provider semantics and Mac-Pixel delivery also remain unqualified.
TalkBack traversal and accessibility focus restoration need attended checks.
The attended checks require the user at the Mac.
