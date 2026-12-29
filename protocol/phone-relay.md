# Relay access of a phone, version 1

A phone that is not on the Mac's network reaches it through the owner's [relay](../push-relay/RELAY-PROTOCOL.md). For that it needs an address, two names, sometimes headers, and a secret that the relay knows. This exchange gives it all of them, before it leaves the network.

Both sides do this exchange, and the phone then uses the relay when it does not reach the Mac directly.

## Exchange

The phone opens its usual enrolled TLS connection with the protocol name `remozio-relay/1` and sends one question. The Mac sends one answer and closes.

1. The phone makes a secret of 32 random bytes and keeps it. It sends only the SHA-256 of it.
2. The Mac stores the hash, signs `relay-allow` for the relay, and answers at once with the state `waiting`.
3. The phone asks again with the same hash, until the state is `ready`. The same hash changes nothing, so asking is safe at any time.

The Mac knows which phone asks only from the TLS connection. No message names a phone, and an answer names only the phone of its own connection.

## Message

One deterministic CBOR map with at most 8192 bytes:

| Key | Value |
|---|---|
| 0 | `dev.remozio.phone.relay` |
| 1 | Version 1 |
| 2 | Kind |
| 3 | 16 random bytes from the question. The answer repeats them |
| 4 | Content |

| Kind | From | Content |
|---|---|---|
| 0, allow | Phone | SHA-256 of the secret, 32 bytes |
| 1, route | Mac | Array: address, `mac`, `phone`, headers, state |
| 2, off | Mac | Null. No relay is set on this Mac |
| 3, failure | Mac | 0: not available now, ask again later. 1: this Mac cannot answer the question |

**Address:** `https://`, a lowercase host name, and the port only when it is not 443. There is no path.

**`mac` and `phone`:** the 32-byte values for the headers `Remozio-Mac` and `Remozio-Phone`.

**Headers:** at most four pairs of name and value that each request to this address needs, for example a Cloudflare Access service token. A name has 1 to 64 letters, digits or hyphens, and occurs once. It is not one that belongs to the connection or to the relay protocol: `Host`, `Connection`, `Upgrade`, `Content-Length`, `Transfer-Encoding`, `Sec-WebSocket-*`, `Remozio-*`. A value has 1 to 1024 visible ASCII characters, with spaces only inside. So a header can never add another line.

**State:**

| Value | Meaning |
|---|---|
| 0, waiting | The relay has not accepted this secret yet |
| 1, ready | The relay accepted it |
| 2, full | There is no place for another phone. The Mac asks the relay again later |

`waiting` can last: the relay may be out of reach, or it may still need Cloudflare Access.

`phone-relay-v1.json` in `vectors/` has valid and invalid messages for both languages.

## Rules for the Mac

- It keeps one hash for each phone, and the newest wins. A late answer of the relay counts only for the hash that it answered.
- It sends the relay at most one secret of a phone every 10 seconds, because each one closes the connections of that phone.
- Unpairing, or a new pairing of the same phone, deletes the hash and asks the relay to forget the phone. A dead push token does not: it says nothing about the relay.
- When a pairing ends in any other way, for example through recovered gateway history, the same happens.
- A new relay address deletes all hashes, because the old relay has seen the secrets. The Mac remembers which phones the old relay knows. When the same address comes back, it first asks that relay to forget them all, and the phones ask again.

## Rules for the phone

- One secret for each relay address. A new address needs a new secret.
- When it changes its secret, it keeps the old one until the new one is `ready`.
- When the relay answers `phone_not_allowed`, it makes a new secret and asks the Mac over the local network.
- When something in front of the relay refuses the phone, the answer is not in the relay's format, for example a login page of Cloudflare Access. The owner may have replaced the token. The phone then asks the Mac again over the local network, with the same hash, and gets the new headers.
- It sends the headers only to the address in the same answer, and it never follows a redirect with them.
- The secret, the headers and the hash never go into a log, a notification or a backup.

The phone asks after pairing, when the app opens, and in the background after its push registration reached the Mac. While the state is not `ready`, it repeats with growing pauses. After `ready`, it asks again after one hour at the earliest, so it learns a new address or token while it is on the Mac's network. The question never goes through the relay.

Each pairing has its own encrypted file, apart from the pairings. The phone deletes it when the pairing is removed or when the Mac answers `off`. A damaged file only costs a new question.

## When the phone uses the relay

Pairing, its receipt, its recovery and this exchange use only the local network. For every other connection, the phone decides for each Mac separately:

| Situation | Order |
|---|---|
| Wi-Fi, Ethernet or USB | Local network, then the relay |
| Only mobile data, and the relay access is `ready` | Relay, then the local network, because the Mac can use the phone's hotspot |
| The local search found nothing and the relay worked in the last 5 minutes, on the same networks | Relay, then the local network |

- The local search takes as long as the setting says, 1 to 10 seconds. When a request waits and the phone has relay access, it takes 3 seconds at most.
- Each Mac gets at most three short connections through the relay at once, and further ones wait. The connection for requests never waits. So the relay, which allows four, never closes it.
- Through the relay, the phone reads the Mac's mode every 20 seconds and not every 10. It counts 120 units for each read. At half of its daily budget, shared by its Macs on the same relay, the regular reads stop. After that it reads when the app opens, when a network arrives, when the user opens the page of the Mac or changes the mode. Requests keep the other half.
- After `daily_limit`, the phone leaves the relay alone until `Retry-After`. After a refusal of the phone or its headers, it leaves the relay alone until the Mac answered `ready` again, or for 10 minutes.
- A new route never sends a decision again. The Mac sends the same request on every route, so its ID and its end stay.

When no route works for 20 seconds, the phone shows the reason if it knows one: the Mac is asleep or offline, the phone is offline, the Mac has no relay, the relay does not accept the phone, or the daily limit is used.
