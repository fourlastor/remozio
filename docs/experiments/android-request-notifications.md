# Android request notifications

Notification taps now use the default combined inbox. They never send a decision.
The generic push notification remains a navigation hint with no request identity or approval action.

## Content

One notification for each request shows the target user, the Mac, the command, the folder and a countdown.
All of it comes from the signed request and its signed status, except the Mac name, which was saved at pairing.

- A command of up to 120 characters without escaped characters appears in full. Any other command appears as the executable path and the number of arguments.
- `argv[0]` is signed separately from the path. When it is neither the path nor its file name, the short form counts it as an argument.
- Text that contains right-to-left characters also uses the short form, because it can move the words around it.
- A path over 400 characters is replaced by a sentence. Android cuts long notification text without a notice.
- The countdown can only move earlier. An uncertain phone clock removes it.
- One request alerts once while the app process lives. Later updates are silent, and they do not bring back a dismissed notification.
- A new connection to the same Mac shows a pending request again without a sound. A request that the user dismissed stays away.
- The notification is urgent. Its channel has high importance, sound and a long vibration.
- The notification is ongoing, so "Clear all" does not remove it. The user can still remove it with a swipe when the phone is unlocked.
- The app asks Android to show the notification as a Live Update: first in the shade, on the lock screen and as a chip in the status bar. The user can turn this off in the Android settings.
- The notification does not turn on the screen by itself. Android's "Wake screen for notifications" setting controls that.
- The notification stays on the phone. Android does not copy it to a watch.
- The notification disappears when the signed time is over.
- Two or more pending requests, from any Mac, have a group summary.

The notification has private visibility. A locked phone that hides sensitive notification content shows only "Approval request" and "Unlock to see the request."
When the user lets Android show sensitive content on the lock screen, a locked phone shows the command. Private visibility cannot override that setting, and Android ignores the lock-screen visibility that an app sets on its channel. An API 37 emulator showed both.
After a process restart, the app no longer knows which notifications the user dismissed. A request that is still pending can then alert again.

## Missed requests

A request that expires before the user handles it leaves one silent notification in the "Missed and finished requests" channel.
It names the Mac but not the command, opens the Requests screen, and disappears after 12 hours.

The phone usually has no open connection in the background, so its own clock cannot tell an expiry from a cancellation on the Mac or an answer from another phone.
When the app shows a request, it also queues one WorkManager job for the signed deadline. The job stores the request target and the deadline, but no command.
At the deadline, the job reads the signed status from the Mac:

| Answer | Notification |
|---|---|
| Expired | "The request expired. The command did not run." |
| Any other result | None |
| The Mac does not answer, or no longer knows the request | "The time to answer is over. Remozio could not check the result." |

- After no answer, the job tries again with increasing delays, up to eight attempts in about one hour. A later answer replaces the text or removes the notification.
- Opening the request in the approval sheet ends the check. A request that only waits behind an open one does not count as opened.
- A decision on this phone ends the check before the decision is sent. A signed result other than expiry also ends it.
- WorkManager keeps an ended job for at least a day, so a restarted process does not start the check again.
- A small private file records that a notification was posted. A retry therefore does not bring back one that the user dismissed.
- Removing or replacing a pairing cancels its jobs and removes its notifications. Posting holds the same lock.
- When the pairing cannot be read, the job tries again and shows nothing.

An API 37 emulator started a stopped app process for a queued job, and the job posted its notification. This check used a synthetic pairing and a debug build without the hardware-key requirement, because the emulator has no secure key storage. The Mac could not answer, so only the third row was seen there. The other rows have unit tests only.

Android can delay a job in Doze or when the app used its background time. An app that the user never opened gets no background time at all. After a forced stop, Android runs no job until the user opens the app. None of these delays was measured on a phone.

## Authenticated targets

The connection observer posts a request notification only after it receives a signed pending status.
The target contains the enrollment record, Mac, account, epoch, request ID and issued-request digest.
Each target has a separate immutable PendingIntent. The URI parser accepts only the fixed version and canonical encoding.
The app resolves the target against the current enrolled connection and authenticated request session.
Display labels, incoming intent extras and request IDs alone cannot select a request.

A matching request without signed status waits for that status. The inbox projection observes signed revisions and closure.
Terminal status or exhausted authorization time produces the unavailable notice instead of opening inspection.
A missing request can arrive during the existing snapshot timeout. The app shows unavailable when that wait ends.
The notice makes no claim about a particular outcome that the phone did not observe.

The observer cancels terminal or retired targets. The system notification timeout uses the authenticated remaining time when known.
Publication and cancellation failures do not stop observation of later signed updates.
Uncertain publication attempts remain tracked for cleanup. No notification contains a decision action.

## Navigation and lifecycle

One retained navigation owner controls the root inspection surface.
A new tap cannot replace an open review or its biometric operation. The latest tap waits until that review closes.
Pairing also defers notification navigation. Neither deferral sends or approves anything.
An exact target can open outside the current list filter. A generic inbox tap resets the filter to all scopes.
Configuration recreation retains handled-intent state. A new process must resolve its intent against current authenticated state again.

## Measured evidence

The affected suites pass 356 Android tests and 281 phone-core tests through ATC, with no failures, errors or skips.
Twelve inbox and notification tests cover scope identity, immutable target encoding, queued taps, signed arrival, terminal tombstones and expiry.
They also cover publication failure, cleanup and the existing combined inbox contracts.
The final passing run retains unchanged source hashes and both XML report sets.

The first finish review found a race: a terminal session could remain in the inbox without being closed.
A notification tap could therefore select that retained session. Navigation now checks its signed status before opening.
The new control covers retained cancellation, signed zero remaining time and locally elapsed authorization time.
The confirmation review found no material regression in that fix.

A leased API 37 emulator ran a debug-only probe with fabricated public target identities.
It published two real local notifications and verified separate PendingIntents.
Sending those intents retained the same MainActivity and navigation ViewModel. Fabricated targets could not select a request.
The probe cancelled both notifications and verified their removal. A settled MainActivity capture shows the unavailable notice.
This receipt predates the final signed-status navigation fix. The final fix has unit and source-review evidence only.

The initial probe failed a check. Its original diagnostics remain retained.
The revised probe awaited asynchronous notification state and used an independent bounded lifetime; it then passed.
The accepted capture is `async-native-untrusted-target.png`. The earlier unrelated screen capture is not evidence.
The emulator returned to its complete pre-test snapshot. The owned snapshot was deleted and the lease released.
No physical device, enrollment key or installed Mac service was used.

## Remaining qualification

The probe used PendingIntent delivery, rather than tapping the system notification shade.
It does not prove FCM delivery, background recovery, a matched live host request, pairing, hardware biometrics or activity restoration after process death.
Runtime interaction while another approval or pairing operation is open still needs qualification.
The dark, larger-text and expanded captures belong to the earlier inbox baseline. They do not verify this extension in those configurations.
The private source needs the full repository gate before publication.

Private evidence remains under `.build/agent-checkpoints/`:

- `android-request-notification-stale-target-gate-20261021/`: final affected suites, source hashes and retained XML reports.
- `android-request-notification-native-20261021/`: APK, probe receipts, accepted capture and initial diagnostics.
- `android-combined-inbox-visual-20261021/round2/`: baseline display context only.
