# Phone relay connector

`RelayConnector` opens an HTTPS connection to a trusted relay endpoint.
It returns an `EncryptedRecordTransport` for the inner TLS connection managed by `TLSRecordSession`.

```mermaid
sequenceDiagram
    participant Host as Phone host
    participant Connector as Relay connector
    participant Relay as HTTPS relay
    participant Mac as Enrolled Mac
    Host->>Connector: Trusted endpoint and scoped Access credential
    Connector->>Relay: Platform TLS trust and hostname validation
    Connector->>Relay: Bounded WebSocket upgrade with Access headers
    Relay-->>Connector: Validated 101 and selected carrier protocol
    Connector-->>Host: Bounded binary record transport
    Host->>Mac: Pinned mutual TLS through opaque relay
    Note over Host,Mac: Only inner authentication can authorize Remozio traffic
```

## Two kinds of relay

| | Used for | Request | Data |
|---|---|---|---|
| `connect` with `PhoneRelayAccess` | The relay of [RELAY-PROTOCOL.md](../../push-relay/RELAY-PROTOCOL.md) | `/v1/relay/phone`, the headers `Remozio-Mac`, `Remozio-Phone` and `Remozio-Secret`, and the headers that the Mac sent | Both sides confirm what they read |
| `connect` with `RelayAccessCredential`, and `connectRecovery` | The earlier tunnel design, on hold in issue #1418 | The path of the endpoint and the two Cloudflare Access headers | Any text ends the connection |

The app uses the first one for every connection of a finished pairing. The rules are in [phone-relay.md](../../protocol/phone-relay.md#when-the-phone-uses-the-relay). `PhoneRelayGrant` and `StoredRelayAccess` keep the access, and `RelayRoutes` chooses the route.

**Refusals.** `PhoneRelayRefusal` says why the relay refused: the Mac is offline or did not answer, the phone is not allowed, or the daily limit is used. Only the relay's own error format names such a reason. A redirect, 401 or 403 in another format comes from a service in front of the relay, so the phone's headers are probably old. The connector reads at most 1 KiB of an answer and never shows it.

**Confirmations.** The phone confirms 256 KiB when its caller asks for more data, and stops sending at 1 MiB that the Mac did not confirm. The confirmations arrive while the caller reads. A send that waits for one longer than 30 seconds ends the connection.

## Trust and credentials

The platform socket factory checks the HTTPS certificate and hostname. TLS 1.2 or TLS 1.3 protects this outer connection. The inner session still requires its enrolled peer pin and client identity.

The host supplies the endpoint from trusted enrollment storage. Push payloads and discovery responses cannot select it. A credential is scoped to the exact host, port, and path. A mismatch fails before connecting. Credentials reach the relay only after HTTPS authentication succeeds.

The upgrade does not follow redirects, persist cookies, or negotiate compression. It reads a response body only to name a refusal. Errors and object descriptions omit credentials and endpoint details. Managed credential strings cannot promise secure erasure. The Android host must load them from protected storage and must not log them.

## Limits and ownership

One deadline covers connection setup, HTTPS authentication, and the upgrade. It defaults to 15 seconds and permits 1–60,000 milliseconds. Headers have a 16 KiB total limit, a 4 KiB line limit, and a 64-field limit. The parser never consumes the first frame as header data.

The selected carrier protocol is `remozio.ciphertext.v1`. It identifies this framing contract; it does not replace inner Remozio protocol negotiation. Binary messages have a maximum size of 32 KiB. Queue capacity defaults to one message. Both limits apply before the first frame is parsed.

The caller supplies a parent scope with a job and owns the returned transport. Cancellation closes TCP before the layered TLS socket. This interrupts pending socket reads. `close()` aborts the connection; `awaitClosed()` joins its carrier jobs. `TLSRecordSession` closes and joins the transport it owns.

Blocking platform DNS or provider work can finish after cancellation. A cancelled setup cannot install a new socket or return a live transport. The connector does not retry. An application request still needs outcome reconciliation after connection loss.

## Why the upgrade is separate

In [Ktor CIO 3.6.0](https://github.com/ktorio/ktor/blob/3.6.0/ktor-client/ktor-client-cio/common/src/io/ktor/client/engine/cio/utils.kt), the upgraded raw WebSocket starts before the client plugin applies its configured frame limit. Remozio constructs its existing bounded framer directly after a small HTTP upgrade parser. This preserves the limit from the first frame. This parser is not a general HTTP client.

## Evidence and remaining integration

Tests use disposable certificates, synthetic credentials, and loopback listeners. They cover certificate and hostname rejection, redirects, header limits, credential scoping, binary exchange, normal close, and cancellation. An oversized frame header fails without its body. A native test connects this carrier and the owned TLS session to the Swift peer.

These checks do not prove Android Conscrypt behavior, Cloudflare Access provisioning, mobile network recovery, or background operation. The production enrollment store, credential loader, wake host, and relay server still need integration. These tests change no real Cloudflare configuration or phone.
