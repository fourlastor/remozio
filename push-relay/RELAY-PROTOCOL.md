# Remozio relay protocol, version 1

The relay passes encrypted data between a phone and its Mac when they are not on the same network. This file says what the Mac, the phone and the relay send to each other. Any host that speaks HTTPS and WebSocket can implement it. The Worker in this folder is one implementation.

The relay never sees a request or a decision. Phone and Mac run their own TLS connection inside the relayed data, and each side checks the other's pinned key. The relay can delay, drop or end a connection. It cannot read or approve anything.

## Values

- Bytes in JSON and in headers are base64url without padding.
- `mac` is the SHA-256 of the Mac's public signing key (65 bytes, uncompressed P-256): 32 bytes.
- `phone` is the handle that the Mac chose for this phone for the push relay: 32 bytes.
- `secret` is the phone's relay secret: 32 random bytes that the Mac makes. The relay stores only its SHA-256.
- `connection` names one relayed connection: 16 random bytes that the relay makes.

An error answer is JSON, `{"error": "<name>"}`. An answer without this format does not come from the relay.

## Signed requests from the Mac

They use the format of the push requests: `POST /v1/<operation>`, a JSON body with `ts`, `id` and the fields below, and the headers `Remozio-Key` and `Remozio-Signature`. The signature covers `remozio-push-relay-v1`, the host, the path and the exact body, separated by newlines. `ts` may differ from the relay's clock by at most 120 seconds.

| Operation | Fields | Answer |
|---|---|---|
| `info` | none | Adds `relay` to the push answer: `ready`, or `needs_access` when the host requires Cloudflare Access and the request did not pass it |
| `relay-allow` | `phone`, `secret_hash` (SHA-256 of the secret) | `ok`, or 409 with the result `phone_limit`. It replaces an earlier secret of the same phone and closes that phone's connections |
| `revoke` | `phone` | `ok` after the phone's push registration and relay secret are deleted and its connections are closed |

The relay answers a repeated `id` with the first answer and changes nothing. An old copy can therefore not allow a phone again after a `revoke`, or remove one that was allowed again.

## Connections

All three are WebSocket upgrades (`GET`, version 13). The client names one subprotocol, and the relay confirms it.

| Path | From | Subprotocol |
|---|---|---|
| `/v1/relay/mac` | Mac, one at a time | `remozio.relay-control.v1` |
| `/v1/relay/mac-connection` | Mac, one for each phone connection | `remozio.ciphertext.v1` |
| `/v1/relay/phone` | Phone | `remozio.ciphertext.v1` |

**The Mac** signs its upgrades. The JSON that would be the body goes into the header `Remozio-Request`, as base64url. It has `ts` and `id`, and for `mac-connection` also `connection`. `Remozio-Key` and `Remozio-Signature` are as above. The `id` of a control connection works once, and so does each `connection`.

**The phone** sends the headers `Remozio-Mac`, `Remozio-Phone` and `Remozio-Secret`.

### Order of events

1. The Mac opens `/v1/relay/mac` and keeps it open. A new control connection replaces the old one.
2. A phone asks for `/v1/relay/phone`. The relay does not answer yet. It sends the Mac this text message:

   ```json
   {"type": "open", "connection": "<connection>", "phone": "<phone>"}
   ```

3. The Mac opens `/v1/relay/mac-connection` with that `connection`.
4. The relay accepts both upgrades. From now on it copies each binary message to the other side, unchanged and in order.
5. When one side closes, the relay closes the other.

The phone's upgrade succeeds only when the Mac is there, so the relay never keeps data for an absent Mac.

The Mac sends the text `ping` on the control connection to keep it open, and the relay answers `pong`. The Mac sends nothing else there. Text is not allowed on the other two connections.

**Idle connections:** the Mac closes a phone connection that carried no data for 10 minutes. The relay does not measure this.

### Refused upgrades

| Status | Error | Meaning |
|---|---|---|
| 400 | `bad_request` | A header or the subprotocol is missing or wrong |
| 401 | `bad_signature`, `bad_time`, `replayed` | The Mac's signature or clock is wrong, or its `id` was used before |
| 403 | `access_required` | This host requires Cloudflare Access, and the request did not pass it |
| 403 | `mac_not_allowed` | The owner did not allow this Mac |
| 403 | `phone_not_allowed` | Unknown phone or wrong secret. The relay does not say which |
| 404 | `unknown_connection` | The phone gave up, or the connection was already opened |
| 426 | `upgrade_required` | Not a WebSocket upgrade |
| 429 | `too_many_connections` | A limit of open connections is reached |
| 429 | `daily_limit` | The budget of this phone or Mac is used. `Retry-After` gives the seconds until it starts again, at midnight UTC |
| 503 | `mac_offline` | The Mac has no control connection. It is asleep, off or without a network |
| 504 | `mac_did_not_answer` | The Mac did not open its side within 10 seconds |

### Close codes

| Code | Reason | Meaning |
|---|---|---|
| 1000 | `peer_closed` | The other side closed |
| 1003 | `text_not_allowed` | Text on a data connection |
| 1008 | `unexpected_message` | The Mac sent something else than `ping` on the control connection |
| 1008 | `mac_not_allowed`, `phone_not_allowed` | The Mac or the phone was removed, or the phone got a new secret |
| 1009 | `message_too_large` | More than 32 KiB in one message |
| 4000 | `replaced` | A new control connection of the same Mac |
| 4001 | `data_limit` | More than 32 MiB in one connection, both directions together. The phone can connect again |
| 4002 | `daily_limit` | The budget is used |

## Limits

| Limit | Value |
|---|---|
| Phones for each Mac | 16 |
| Open connections for each phone | 4 |
| Open connections for each Mac | 16 |

**Budget.** One message costs 1 unit, and opening a connection costs 40. Units are taken in groups of 40, so a short connection can cost up to 40 units more than it used. All allowed Macs share 1,000,000 units a day, in equal parts. One phone can use at most a quarter of its Mac's part. On Cloudflare's free plan, this keeps the relay below half of the daily requests, so that it cannot stop the pushes.

## Cloudflare Access

This is a layer in front of the relay and not part of the protocol. A host that uses it needs two more headers on every request of the Mac and the phone: `CF-Access-Client-Id` and `CF-Access-Client-Secret`. Access can refuse a request before it reaches the relay, with an answer that does not have the relay's error format.

The Worker in this folder requires Access for `relay-allow` and for all three connections. Push works without it. Another host may protect the relay in another way.
