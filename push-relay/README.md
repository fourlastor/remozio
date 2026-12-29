# Remozio push relay

The push relay lets your Mac wake your phone when a command waits for your approval. It is a small Cloudflare Worker that you deploy to your own Cloudflare account. It holds your Firebase key, so the Mac app never needs one.

Each person who uses Remozio runs their own relay. No public build of Remozio points at anybody's relay.

The same Worker can also pass encrypted data between the phone and the Mac when they are not on the same network. This part is optional. See [Use the phone on another network](#use-the-phone-on-another-network).

Status: the Mac app does not use the relay yet. That change follows in issue #1185. Until then, steps 3 and 4 below describe the planned Mac settings.

## What the relay does

The Mac sends the relay a short signed request. The relay then sends a Firebase Cloud Messaging (FCM) data message to your phone. The message contains no command, no folder and no text. It only contains random identifiers that tell the phone to connect to the Mac and fetch the request over its own encrypted connection.

The relay accepts requests only from Macs that you allow. A Mac can only reach the phones that it registered itself. The relay can only send the two fixed message formats that the phone accepts.

## What the relay stores

| Where | What |
|---|---|
| Worker secrets | Your Firebase service account, a key that encrypts phone tokens, and one public key for each Mac you allow |
| One Durable Object for each Mac | An encrypted FCM token for each paired phone (at most 16), the identifiers of requests from the last 10 minutes, and rate-limit counters |
| A second Durable Object for each Mac that relays | A hash of each phone's relay secret, the Mac's public key, the identifiers of requests from the last 10 minutes, and the daily budgets |

The relay does not store or log commands, phone names, request bodies, phone tokens or IP addresses. Each request writes one log line with the operation, the HTTP status and the first 8 characters of a hash of the Mac's key.

At normal use, the relay fits in the Cloudflare Workers Free plan.

## Before you start

You need:

- A Cloudflare account.
- A Google account for Firebase.
- Node.js 22.18 or later.
- The [Cloudflare CLI](https://developers.cloudflare.com/cf/get-started/) (`cf`). You can also use the copy that `npm ci` installs in this folder, with `npx cf`.

## 1. Create a Firebase project

1. In the [Firebase console](https://console.firebase.google.com/), create a project.
2. Add an Android app with the package name `dev.sebastiano.remozio.android`. Download its `google-services.json`. The phone needs this file in step 5.
3. Open **Project settings > Service accounts**, and select **Generate new private key**. This downloads a service account JSON file. Only the relay uses it. Never import it into the Mac or the phone.

Debug builds of the Android app use the package name `dev.sebastiano.remozio.android.debug`. To use a debug build, add a second Android app with that name in Firebase, and change `ANDROID_PACKAGE` in `cloudflare.config.ts`.

## 2. Deploy the relay

Run these commands in this `push-relay` folder.

1. Install the dependencies:

   ```sh
   npm ci
   ```

2. Sign in to Cloudflare:

   ```sh
   cf auth login
   ```

3. Make a secrets file from the service account JSON. The script also makes a new random key for the stored phone tokens:

   ```sh
   node scripts/secrets-file.mjs ~/Downloads/your-service-account.json relay-secrets.json
   ```

4. Deploy the Worker with those secrets:

   ```sh
   cf deploy --secrets-file relay-secrets.json
   ```

5. Delete the secrets file and the downloaded service account JSON. The relay now holds the only copy that it needs:

   ```sh
   rm relay-secrets.json ~/Downloads/your-service-account.json
   ```

The deploy prints the relay's address, for example `https://remozio-push-relay.<your-subdomain>.workers.dev`. This is your relay URL.

To update the relay code later, run `npm ci` and `cf deploy` again. Then run `cf workers secrets list` and check that `FCM_SERVICE_ACCOUNT`, `TOKEN_KEY` and your `MAC_KEY_...` secrets are still there.

## 3. Allow your Mac

1. On the Mac, open Remozio **Settings > Push notifications**, and enter your relay URL.
2. The Mac shows a command that allows this Mac. It looks like this:

   ```sh
   cf workers secrets update MAC_KEY_0123456789abcdef --worker remozio-push-relay --type secret_text --text <this Mac's public key>
   ```

3. Copy the command and run it on a computer where you are signed in to Cloudflare.
4. On the Mac, select **Check**.

Each Mac has its own secret, named after its key. Allowing a new Mac adds one secret and does not change the Macs you allowed before.

The value is the Mac's public key, so it is safe to copy. It cannot send anything without the private key, which never leaves the Mac.

## 4. Pair your phone

Pair the phone with the Mac as usual. The Mac registers the phone with the relay. The relay then sends a test message, and the phone confirms it to the Mac. This proves that the phone and the relay use the same Firebase project.

## 5. Set up the phone

In the Android app, open **Settings > Notifications** and import the `google-services.json` from step 1. You only do this once.

## Use the phone on another network

Status: nobody can use this yet. The Mac can send the Access token and keeps a connection to the relay, but the phone app does not connect. That change follows in issue #1419.

The phone and the Mac keep their own encrypted connection, and the relay only passes its data. The relay cannot read a request and cannot approve one.

This part works only behind [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/), which stops strangers before they reach the Worker. Push works without it. In Cloudflare Zero Trust:

1. Create a service token.
2. On the Mac, open **Remozio > Settings > Push notifications** and save the token's Client ID and Client Secret. Do this **before the next step**: once Access is active, it refuses every request without the token, and push notifications stop.
3. Create a self-hosted Access application for the relay's exact address, for example `remozio-push-relay.<your-subdomain>.workers.dev`. Use an address and not the Worker itself, because Access for a whole Worker refuses WebSocket connections.
4. Give it one policy with the action **Service Auth** that includes this token.
5. Wait until the Mac's settings say that Cloudflare Access protects the relay.

A new Access application needs about half a minute until it works everywhere. During this time, some requests can still pass without the token, so do not trust one single check. The Mac asks every 10 seconds for two minutes, and then every 10 minutes. **Check** in the settings starts this again.

When Access refuses a request, its answer is status 403 with a web page, not the error format of the relay. The Mac's settings then say that Access refused the token.

The Mac keeps the token in Remozio's protected storage and sends it only to the relay address that you saved it for. The app never shows the secret again. A new relay address deletes the token, an uninstall deletes it with the other data, and the setup export does not contain it. A deleted token still works for anyone who has a copy, so rotate it in Cloudflare if you think that somebody does.

**After you lose a phone,** do these steps in this order:

1. Remove the phone on the Mac. This also ends the phone's open connections at the relay.
2. In Cloudflare Zero Trust, **rotate** the service token. You cannot delete a token that an Access policy uses. The token keeps its client ID and gets a new secret. Cloudflare refuses the old secret after about 20 seconds.
3. On the Mac, select **Replace Token** in the push notification settings and enter the new secret. Your other phones need it too.

After step 1, the lost phone cannot reach your Mac anymore, but it still has the old token. With it, somebody could use up the free daily requests of your Cloudflare account, and then push notifications stop too. Do not rotate the token first: Access would then also refuse the Mac's request to remove the phone, until the Mac has the new secret.

## Remove a Mac

Delete that Mac's secret. Its requests stop at once, and its open relay connections end at the next message:

```sh
cf workers secrets delete MAC_KEY_0123456789abcdef --worker remozio-push-relay
```

Run `cf workers secrets list` to see the names of the allowed Macs. The tokens that this Mac registered stay in the relay's storage, encrypted, but no request can reach them anymore.

## Replace the keys

- **Firebase service account:** make a new key in Firebase, make a new secrets file as in step 2, and deploy again with `--secrets-file`. Then delete the old key in Firebase. Note that this also makes a new `TOKEN_KEY`. The relay then cannot read the stored phone tokens, so it deletes each one on its next use, and the Mac registers that phone again.
- **A Mac's key:** remove the Mac as above. The Mac shows a new command after it makes a new key.

## Delete the relay

```sh
cf workers delete remozio-push-relay
```

Then delete the Firebase project, or only its service account key, in the Firebase console.

## Limits

These limits are fixed in the code:

| Limit | Value |
|---|---|
| Request body | 2 KiB |
| Phone token | 1 KiB |
| Phones for each Mac | 16 |
| Wakes and challenges for each Mac | 30 a minute and 300 an hour |
| Wakes and challenges for each phone | 3 at once, then 1 every 2 seconds |
| Registrations and removals for each Mac | 60 an hour |

A wake that the phone's own limit refuses does not count against the Mac's limits. A check (`info`) changes nothing and has no limit.

## Protocol

Every request is `POST /v1/<operation>` with a JSON body and two headers:

- `Remozio-Key`: the Mac's P-256 public key, as the 65-byte uncompressed point in base64url without padding.
- `Remozio-Signature`: an ECDSA P-256 SHA-256 signature, as the 64-byte `r || s` form in base64url without padding. The Mac signs `remozio-push-relay-v1`, a newline, the relay host, a newline, the path, a newline, and then the exact body bytes.

Every body has `ts`, the time in Unix seconds, and `id`, 16 random bytes. The relay refuses a request whose time is more than 120 seconds away from its own clock. It answers a repeated `id` from the last 10 minutes with the first reply and does nothing else. All byte fields are base64url without padding.

| Operation | Other body fields | Reply on success |
|---|---|---|
| `info` | none | `{"result":"ok","project_id":...,"package":...,"relay":...}` |
| `register` | `phone` (32 bytes), `token` (the FCM token) | `{"result":"ok"}`, or status 409 with `{"result":"phone_limit"}` |
| `challenge` | `phone`, `candidate` (16 bytes), `challenge` (32 bytes), `enrollment` (32 bytes) | `{"result": "sent" \| "unknown_phone" \| "unregistered" \| "wrong_project"}` |
| `wake` | `phone`, `wake` (32 bytes), `enrollment` (32 bytes), `ttl` (1 to 300 seconds) | the same as `challenge` |
| `revoke` | `phone` | `{"result":"ok"}`, also when the phone was not registered |

The relay between the phone and the Mac has its own document, [RELAY-PROTOCOL.md](RELAY-PROTOCOL.md). It also describes the operation `relay-allow` and the values of `relay`.

`unregistered` means that Firebase no longer knows the phone's token. `wrong_project` means that the token belongs to another Firebase project. In both cases the relay deletes the phone, and the Mac asks the phone to register again.

Errors: 400 for a malformed body, 401 for a wrong signature or time, 403 for a Mac that is not allowed, 404 for an unknown path, 405 for a method other than POST, 413 for a body above 2 KiB, 429 with `Retry-After` when a limit is reached, 500 when the relay's own secrets are missing or wrong, and 502 when Firebase fails (with `Retry-After` when Firebase sends one).

## Development

```sh
npm ci
npm test
npm run typecheck
```

The tests run the Worker in the local Workers runtime. They make new test keys on each run, and they replace every request to Google with a fake, so they need no Cloudflare or Firebase account. They also decide for each request whether Cloudflare Access let it through, so they do not test Access itself.
