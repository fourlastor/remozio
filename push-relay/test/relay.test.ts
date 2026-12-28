import { runInDurableObject } from "cloudflare:test";
import { exports } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MAX_PHONES } from "../src/mac.ts";
import { bytes, call, fakeGoogle, fcmError, freshClock, standardBase64, type FakeGoogle } from "./helpers.ts";

let google: FakeGoogle;
let clock: ReturnType<typeof freshClock>;

beforeEach(() => {
	clock = freshClock();
	google = fakeGoogle();
});
afterEach(() => vi.restoreAllMocks());

async function registered(token = `token-${bytes(8)}`, mac?: "mac" | "second"): Promise<string> {
	const phone = bytes(32);
	const response = await call("register", { phone, token }, { mac });
	expect(response.status).toBe(200);
	return phone;
}

function wakeFields(phone: string, ttl = 30) {
	return { phone, wake: bytes(32), enrollment: bytes(32), ttl };
}

describe("operations", () => {
	it("info reports the Firebase project and the Android package", async () => {
		const response = await call("info");
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({
			result: "ok",
			project_id: "relay-test",
			package: "dev.sebastiano.remozio.android",
			relay: "ready",
		});
		expect(google.sent).toEqual([]);
	});

	it("wake sends one high-priority data message in the phone's existing format", async () => {
		const phone = await registered("phone-token-1");
		const fields = wakeFields(phone, 45);
		const response = await call("wake", fields);
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ result: "sent" });
		expect(google.sent).toEqual([
			{
				token: "phone-token-1",
				data: { wake_v1: standardBase64(fields.wake), enrollment_v1: standardBase64(fields.enrollment) },
				android: { priority: "HIGH", ttl: "45s", restricted_package_name: "dev.sebastiano.remozio.android" },
			},
		]);
		expect(google.authorizations).toEqual(["Bearer access-1"]);
	});

	it("wake accepts a lifetime of 300 seconds", async () => {
		const phone = await registered();
		expect((await call("wake", wakeFields(phone, 300))).status).toBe(200);
		expect(google.sent.map((message) => message.android.ttl)).toEqual(["300s"]);
	});

	it("challenge sends a normal-priority token challenge", async () => {
		const phone = await registered("phone-token-2");
		const fields = { phone, candidate: bytes(16), challenge: bytes(32), enrollment: bytes(32) };
		const response = await call("challenge", fields);
		expect(await response.json()).toEqual({ result: "sent" });
		expect(google.sent).toEqual([
			{
				token: "phone-token-2",
				data: {
					candidate_v1: standardBase64(fields.candidate),
					token_challenge_v1: standardBase64(fields.challenge),
					enrollment_v1: standardBase64(fields.enrollment),
				},
				android: { priority: "NORMAL", ttl: "30s", restricted_package_name: "dev.sebastiano.remozio.android" },
			},
		]);
	});

	it("register replaces the token of an existing handle", async () => {
		const phone = await registered("old-token");
		expect((await call("register", { phone, token: "new-token" })).status).toBe(200);
		await call("wake", wakeFields(phone));
		expect(google.sent.map((m) => m.token)).toEqual(["new-token"]);
	});

	it("a handle that was never registered sends nothing", async () => {
		const response = await call("wake", wakeFields(bytes(32)));
		expect(await response.json()).toEqual({ result: "unknown_phone" });
		expect(google.sent).toEqual([]);
	});

	it("revoke deletes the token before it answers, and can be repeated", async () => {
		const phone = await registered();
		expect(await (await call("revoke", { phone })).json()).toEqual({ result: "ok" });
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "unknown_phone" });
		expect(await (await call("revoke", { phone })).json()).toEqual({ result: "ok" });
		expect(google.sent).toEqual([]);
	});

	it("a Mac cannot reach a phone that another Mac registered", async () => {
		const phone = await registered("first-mac-token", "mac");
		const response = await call("wake", wakeFields(phone), { mac: "second" });
		expect(await response.json()).toEqual({ result: "unknown_phone" });
		const revoke = await call("revoke", { phone }, { mac: "second" });
		expect(revoke.status).toBe(200);
		expect(await (await call("wake", wakeFields(phone), { mac: "mac" })).json()).toEqual({ result: "sent" });
		expect(google.sent.map((m) => m.token)).toEqual(["first-mac-token"]);
	});

	it("refuses a new phone beyond the limit, but still updates a known one", async () => {
		const phones: string[] = [];
		for (let i = 0; i < MAX_PHONES; i++) phones.push(await registered(undefined, "second"));
		const extra = await call("register", { phone: bytes(32), token: "extra" }, { mac: "second" });
		expect(extra.status).toBe(409);
		expect(await extra.json()).toEqual({ result: "phone_limit" });
		expect((await call("register", { phone: phones[0], token: "updated" }, { mac: "second" })).status).toBe(200);
		for (const phone of phones) await call("revoke", { phone }, { mac: "second" });
	});
});

describe("Firebase answers", () => {
	it("deletes a handle whose token Firebase no longer knows", async () => {
		const phone = await registered();
		google.replies.push(() => fcmError(404, "UNREGISTERED"));
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "unregistered" });
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "unknown_phone" });
		expect(google.sent.length).toBe(1);
	});

	it("reports a token from another Firebase project", async () => {
		const phone = await registered();
		google.replies.push(() => fcmError(403, "SENDER_ID_MISMATCH"));
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "wrong_project" });
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "unknown_phone" });
	});

	it("passes on a temporary failure, and the same request can be sent again", async () => {
		const phone = await registered();
		google.replies.push(() => fcmError(503, "UNAVAILABLE", { "retry-after": "7" }));
		const id = bytes(16);
		const fields = wakeFields(phone);
		const failed = await call("wake", fields, { id });
		expect(failed.status).toBe(502);
		expect(failed.headers.get("retry-after")).toBe("7");
		clock.advance(2000);
		const retried = await call("wake", fields, { id });
		expect(await retried.json()).toEqual({ result: "sent" });
		expect(google.sent.length).toBe(2);
	});

	it("reuses one OAuth access token and renews it after Firebase rejects it", async () => {
		const phone = await registered();
		await call("wake", wakeFields(phone));
		clock.advance(2000);
		await call("wake", wakeFields(phone));
		const before = google.oauthCalls;
		google.replies.push(() => new Response("{}", { status: 401 }));
		clock.advance(2000);
		expect((await call("wake", wakeFields(phone))).status).toBe(502);
		clock.advance(2000);
		await call("wake", wakeFields(phone));
		expect(google.oauthCalls).toBe(before + 1);
		const claims = JSON.parse(atob(google.assertions.at(-1)!.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
		expect(claims).toMatchObject({
			iss: "relay@relay-test.iam.gserviceaccount.com",
			aud: "https://oauth2.googleapis.com/token",
			scope: "https://www.googleapis.com/auth/firebase.messaging",
		});
		expect(claims.exp - claims.iat).toBe(3600);
	});
});

describe("authentication", () => {
	it("refuses a Mac that the owner has not allowed", async () => {
		const response = await call("info", {}, { mac: "other" });
		expect(response.status).toBe(403);
	});

	it("refuses a missing or wrong signature", async () => {
		expect((await call("info", {}, { signature: null })).status).toBe(401);
		expect((await call("info", {}, { signature: bytes(64) })).status).toBe(401);
		expect((await call("info", {}, { signature: bytes(10) })).status).toBe(401);
	});

	it("refuses a request whose body was changed after signing", async () => {
		const phone = await registered();
		const body = JSON.stringify({ ts: Math.floor(Date.now() / 1000), id: bytes(16), phone });
		const signBody = JSON.stringify({ ts: Math.floor(Date.now() / 1000), id: bytes(16), phone: bytes(32) });
		expect((await call("revoke", {}, { body, signBody })).status).toBe(401);
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "sent" });
	});

	it("refuses a request signed for another relay or another operation", async () => {
		expect((await call("info", {}, { host: "other.relay.test" })).status).toBe(401);
		const phone = await registered();
		const body = JSON.stringify({ ts: Math.floor(Date.now() / 1000), id: bytes(16), phone });
		// Signed as a revoke, sent to another operation with the same body.
		const moved = await call("register", {}, { body, path: "/v1/register", signPath: "/v1/revoke" });
		expect(moved.status).toBe(401);
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "sent" });
	});

	it("refuses a request that is too old or from the future", async () => {
		const now = Math.floor(Date.now() / 1000);
		expect((await call("info", {}, { ts: now - 121 })).status).toBe(401);
		expect((await call("info", {}, { ts: now + 121 })).status).toBe(401);
		expect((await call("info", {}, { ts: now - 119 })).status).toBe(200);
	});

	it("answers a repeated request with the first reply and does not send again", async () => {
		const phone = await registered();
		const id = bytes(16);
		const fields = wakeFields(phone);
		const first = await call("wake", fields, { id });
		const second = await call("wake", fields, { id });
		expect(await first.json()).toEqual({ result: "sent" });
		expect(await second.json()).toEqual({ result: "sent" });
		expect(google.sent.length).toBe(1);
	});

	it("sends once when two requests with the same id arrive together", async () => {
		const phone = await registered();
		const id = bytes(16);
		const fields = wakeFields(phone);
		const replies = await Promise.all([call("wake", fields, { id }), call("wake", fields, { id })]);
		expect(google.sent.length).toBe(1);
		const statuses = replies.map((r) => r.status).sort();
		expect(statuses[0]).toBe(200);
		// The second one either gets the first reply or is told to ask again.
		expect([200, 429]).toContain(statuses[1]);
		expect(await (await call("wake", fields, { id })).json()).toEqual({ result: "sent" });
		expect(google.sent.length).toBe(1);
	});

	it("does not let a repeated id carry a different request", async () => {
		const phone = await registered();
		const id = bytes(16);
		await call("revoke", { phone: bytes(32) }, { id });
		await call("revoke", { phone }, { id });
		expect(await (await call("wake", wakeFields(phone))).json()).toEqual({ result: "sent" });
	});
});

describe("request format", () => {
	it("refuses unknown paths and other methods", async () => {
		expect((await call("send", {}, { path: "/v1/send" })).status).toBe(404);
		expect((await call("info", {}, { path: "/info" })).status).toBe(404);
		expect((await call("info", {}, { method: "GET" })).status).toBe(405);
	});

	it("refuses a body larger than 2 KiB before checking anything else", async () => {
		const response = await call("register", { phone: bytes(32), token: "x".repeat(2100) });
		expect(response.status).toBe(413);
	});

	it.each([
		["a missing field", "wake", { phone: "P", wake: "W", enrollment: "E" }],
		["an extra field", "revoke", { phone: "P", note: "hello" }],
		["a short handle", "revoke", { phone: bytes(31) }],
		["padded base64", "revoke", { phone: `${"A".repeat(43)}=` }],
		["standard base64 characters", "revoke", { phone: `+${"A".repeat(42)}` }],
		["a TTL above 300 seconds", "wake", { phone: "P", wake: "W", enrollment: "E", ttl: 301 }],
		["a TTL of zero", "wake", { phone: "P", wake: "W", enrollment: "E", ttl: 0 }],
		["a fractional TTL", "wake", { phone: "P", wake: "W", enrollment: "E", ttl: 1.5 }],
		["a token with a space", "register", { phone: "P", token: "a b" }],
		["an empty token", "register", { phone: "P", token: "" }],
		["a token above 1 KiB", "register", { phone: "P", token: "t".repeat(1025) }],
	])("refuses %s", async (_name, op, fields) => {
		const resolved = Object.fromEntries(
			Object.entries(fields).map(([key, value]) => [
				key,
				value === "P" || value === "W" || value === "E" ? bytes(32) : value,
			]),
		);
		const response = await call(op, resolved);
		expect(response.status).toBe(400);
		expect(google.sent).toEqual([]);
	});

	it("refuses a body that is not a JSON object", async () => {
		expect((await call("info", {}, { body: "[]" })).status).toBe(400);
		expect((await call("info", {}, { body: "not json" })).status).toBe(400);
	});
});

describe("privacy", () => {
	it("logs no token, handle or body", async () => {
		const log = vi.spyOn(console, "log");
		const phone = await registered("secret-phone-token");
		await call("wake", wakeFields(phone));
		await call("revoke", { phone });
		const output = log.mock.calls.flat().join("\n");
		expect(output).not.toContain("secret-phone-token");
		expect(output).not.toContain(phone);
		expect(log.mock.calls.length).toBeGreaterThan(0);
		for (const [line] of log.mock.calls) {
			expect(Object.keys(JSON.parse(line as string)).sort()).toEqual(["mac", "op", "status"]);
		}
	});

	it("stores tokens encrypted", async () => {
		const phone = await registered("plain-token-value");
		const response = await call("info");
		expect(response.status).toBe(200);
		const stub = exports.PushRelayMac.get(exports.PushRelayMac.idFromName(await fingerprintOfMac()));
		await runInDurableObject(stub, (_instance, state) => {
			const rows = state.storage.sql.exec<{ handle: string; token: ArrayBuffer }>("SELECT handle, token FROM phones").toArray();
			const row = rows.find((r) => r.handle === phone);
			expect(row).toBeDefined();
			const stored = new TextDecoder("latin1").decode(row!.token);
			expect(stored).not.toContain("plain-token-value");
		});
	});
});

async function fingerprintOfMac(): Promise<string> {
	const { env } = await import("cloudflare:workers");
	const jwk = JSON.parse(env.TEST_MAC_PRIVATE_JWK) as JsonWebKey;
	const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
	const raw = await crypto.subtle.exportKey("raw", key);
	return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", raw as ArrayBuffer)), (b) => b.toString(16).padStart(2, "0")).join("");
}
