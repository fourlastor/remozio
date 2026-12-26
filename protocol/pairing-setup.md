# Restricted pairing exchange

An unpaired phone can submit public claims through a separate TLS profile. This exchange grants no approval or enrollment authority.
The invitation supplies the expected Mac pins. The phone must authenticate those pins through an independent setup surface.

```mermaid
sequenceDiagram
    participant Phone as Android setup owner
    participant Transport as Mac transport role
    participant App as Signed Mac app
    participant Root as Mac authority
    Phone->>Transport: Fresh TLS 1.3; pairing ALPN
    Transport->>Phone: Hello
    Phone->>Transport: Public phone proposal
    Transport->>App: Claims bound to the TLS candidate key
    App->>Root: Stage through authenticated local channel; admin authorization
    Root->>App: Fresh complete transcript
    App->>Transport: Returned transcript
    Transport->>Phone: Complete transcript
    Note over App,Phone: Independently verify and confirm the complete transcript
    Note over Phone: Retain PREPARED; request fresh hardware biometric proof
    Phone->>Transport: Setup ID, digest, biometric signature
    Transport->>App: Checked proof
    App->>Root: Commit with confirmation and admin authorization
    Root->>App: Receipt after durable commit
    App->>Transport: Authority receipt
    Transport->>Phone: Checked receipt
    Note over Phone: Verify receipt before activation
```

The diagram includes required integration. The current components implement the network exchange and the existing local staging adapter.
The signed app control bridge, production startup, setup screens, and hardware enrollment integration remain separate work.

## TLS and discovery

Use fresh TLS 1.3 with ALPN `remozio-pairing/1`. Disable resumption, tickets, and early data.
The phone pins the invitation transport key. The Mac requires a valid P-256 client certificate and binds its key to the proposal.
A client certificate proves key possession. It does not prove enrollment, hardware custody, or administrator consent.

This listener is separate from `remozio/1`, which accepts enrolled approval peers. Never insert a setup candidate into that peer set.
Local discovery uses `_remozio-pairing._tcp.` and the full Mac/account IDs in its service name.
Discovery supplies address hints only. TLS and invitation checks supply the expected identity.
Loopback fixtures do not advertise a service.

The default listener permits two concurrent candidates. Configuration permits 1 through 64.
The handshake limit defaults to 15 seconds and cannot exceed 60 seconds. The setup limit defaults to five minutes and cannot exceed it.
These elapsed limits do not replace the independent Root deadline or current-policy checks.

## Canonical frames

Prefix each deterministic CBOR frame with a four-byte unsigned big-endian length.
Reject zero lengths and lengths above 132,256 bytes before reading the body. Frame limits are depth 2 and 20 items.
Use exactly these map fields:

| Key | Value |
| --- | --- |
| 0 | `dev.remozio.pairing.exchange` |
| 1 | Version 1 |
| 2 | Message kind below |
| 3 | Kind-specific body |

| Kind | Direction | Body |
| --- | --- | --- |
| 0: hello | Mac to phone | null |
| 1: proposal | Phone to Mac | Canonical phone proposal bytes |
| 2: transcript | Mac to phone | Canonical complete pairing transcript bytes |
| 3: proof | Phone to Mac | Setup ID (16 bytes), digest (32 bytes), signature (64 bytes) |
| 4: receipt | Mac to phone | Setup ID (16 bytes), digest (32 bytes), signature (64 bytes) |

Reject unknown versions, kinds, fields, malformed types, noncanonical encodings, and trailing bytes.
A proof-shaped frame is not an authenticated proof. Verify the complete transcript signing input and its required purpose.
No frame can carry administrator authorization, commands, credentials, or an approval response.

The phone proposal uses four fields: domain `dev.remozio.pairing.proposal`, version 1, canonical phone offer bytes, and three key rows.
Each row contains a 16-byte key ID and a valid 65-byte P-256 point, in transport, decision, biometric order.
All three IDs and points must differ. Proposal limits are 66,000 bytes, depth 3, and 26 items.
The phone can add its name as text in field 5, with the rules from the [pairing transcript](pairing-transcript.md#encoding).
Root copies the name into the transcript. The phone refuses a transcript with another name.
A Mac from before this field refuses a proposal that has it. Update the Mac before the phone.
The proposal must use the phone role. The setup channel checks the invitation scope and exact returned phone claims.
Version 1 adds an enrollment and retains its original encoding. It requires a phone ID that has no retained enrollment.
A Mac can export a re-pair invitation for an eligible retained predecessor. The `remozio-repair:v1:` text
contains unpadded base64url for deterministic CBOR `[1, invitationBytes, [macID, accountID, phoneID, epoch]]`.
The CBOR is at most 640 bytes. Each ID and the epoch are 16 bytes. The Mac and account must match the
embedded canonical ordinary invitation. The envelope carries the selection and existing pins. The setup
exchange authenticates the Mac and authorizes the exact transcript after comparison and biometric proof.

Root uses verified retained pairing transcripts to identify the latest epoch in the phone's enrollment history.
Only that epoch can be selected for re-pair, and it must already be revoked. Root checks it at export, staging, and commit.
An ambiguous or unreadable history blocks re-pair for that phone. Other phones keep their own eligibility.

The Mac binds the listener to its own retained selection. It admits only a proposal for that predecessor
and a different epoch of the same phone. An ordinary invitation admits only the ordinary proposal.
A replacement export waits for the helper to drain the prior listener and candidates for that predecessor.
Other pairings can open after the old control connection closes. A submitted commit settles before the app
releases the old generation. If the Root result stays unknown, the app blocks that predecessor for the rest of
the app process. The signed receipt stays available after the listener closes.

The client can time out while the helper drains an old endpoint. If the old endpoint stays stuck, re-pair for
that predecessor stays blocked until the helper restarts. The app and helper ship together for the new local
drain selector. They use the existing handshake.

The re-pair proposal uses version 2 and adds field 4, an array containing the predecessor phone ID and epoch.
Both are 16-byte strings. The phone offer must retain that phone ID and specify a different epoch.
Reject version 2 without field 4, version 1 with field 4, and any mismatch between the proposal and the returned transcript.
Peers that support only version 1 refuse this proposal.

## Authorization and recovery

For ordinary pairing, the local adapter constructs a temporary legacy transcript from authenticated Root context and the phone claims.
It sends it through the existing local version 1 staging call. For re-pair, it forwards the canonical version 2 proposal in that call.
Root supplies the actual Mac fields and binds the predecessor through the existing signed transcript replacement field.
Temporary IDs, challenges, revisions, and times never travel over the setup network. Confirm and sign only the actual returned transcript.
This adapter does not change the existing local handshake or administrator authorization contract.

Accept one proposal, one returned transcript, one proof, and one receipt, in order.
Bind both signatures to the same setup ID and digest. Use PHONE_BIOMETRIC for the phone proof and MAC_COMMIT for the receipt.
The network owner verifies signatures mathematically. Root still checks consent, current policy, freshness, and durable commit.
For re-pair, Root checks the exact retained predecessor at staging and commit. It must already be revoked.
Root retains the old row and commits only the new enrollment, with a fresh epoch and three fresh keys.
Root refuses a key already present in any retained enrollment.
An exact recovered revocation remains evidence for that epoch. A phone-wide restriction for unknown gateway history requires separate administrator recovery.
The receipt format stays the same and confirms the full transcript.
For re-pair, Android matches the invitation and both pins to one retained predecessor. The encrypted archive reserves one attempt per Mac before allocating keys. Android saves the proposal before its first write, then saves the exact transcript before comparison. It records that proof may have been sent before sending any proof bytes. A restart can clean up the attempt and its new keys when the archive proves proof was never sent. A possibly submitted proof leaves one recoverable attempt and does not replay setup traffic.

Android activates only after it verifies the authority receipt. Activation retires the pinned local predecessor and records the successor in the same archive write. **Remove from this phone** only removes the selected local pairing. If it has a pending ordinary replacement, finish or cancel that pairing first. Revocation is in **Paired phones** on the Mac. The user can start ordinary pairing with a new phone ID while an ambiguous re-pair remains recoverable. The user can also explicitly abandon a re-pair whose proof may have been sent, when no setup or receipt check uses it. This needs no other pairing, because the Mac may be gone or its app may be installed again. Android retires the pending keys and releases the slot. The action sends no setup or revocation request to the Mac. If Root already committed, the extra phone may still need revocation in **Paired phones**. Issue [#901](https://github.com/rock3r/remozio/issues/901) tracks a signed terminal no-commit response. iOS still uses ordinary pairing preview only.

The first durable re-pair reservation upgrades the enrollment archive to version 3. The archive stays at version 3 after cleanup. Older apps refuse to open it and preserve its bytes. **Your Macs** reads the archive without changing it or retiring keys. Android reconciles abandoned re-pair work when the app starts, when setup inspects or reserves a re-pair, after activation, and when the re-pair owner closes. Reconciliation can write the archive and retire unreferenced keys. A cleanup failure after activation leaves the successful result intact. Android can retry cleanup at the next startup or setup.

A failed receipt delivery leaves the result ambiguous. Preserve PREPARED for receipt recovery or explicit local abandonment.
Never resubmit the commit automatically. Closing the listener stops admission, aborts I/O, cancels handlers, and awaits their actual completion.

## Evidence boundaries

Shared Swift and Kotlin vectors cover all five frame kinds, phone claims, malformed fields, limits, and type confusion.
Injected streams test fragmentation, state transitions, deadlines, cancellation, and receipt rejection. They prove no TLS identity or hardware custody.
The native/JVM loopback experiment uses real TLS and disposable software keys. It tests the complete restricted exchange and negative identity controls.
Its authority receipt is a software fixture. It does not prove Root durability, administrator consent, Pixel biometrics, or installed account separation.

The [measured TLS record](../docs/experiments/evidence/2026-10-14-pairing-setup-tls.json) retains the four native/JVM results and source hashes.

## Discard an expired re-pair attempt

Paired Phones lists attempts after the Mac records that they expired or that the authority retired.
Each row identifies the phone and tells you why the attempt ended. If its time elapsed, the row
also shows the original deadline. The Mac records that an attempt ended before it shows a row.

Discard requires confirmation and administrator authorization. It removes one exact attempt on this Mac.
The phone will no longer receive expiry proof for that attempt. It keeps its preparation until you pair it
again or remove the preparation on the phone. A proof from a lookup that the Mac authorized before
the removal can still arrive and remains valid.

If the discard fails before the app sends it, the app reports that it made no change.
If the app loses the reply after sending the request, it checks whether the attempt is still listed.
An absent row does not confirm which operation removed it. The app does not repeat the discard automatically.
