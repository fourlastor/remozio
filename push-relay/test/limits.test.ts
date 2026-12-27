import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { CHANGES_PER_HOUR, PHONE_BURST, SENDS_PER_MINUTE } from "../src/mac.ts";
import { bytes, call, fakeGoogle, freshClock, type FakeGoogle } from "./helpers.ts";

// Storage is shared by the tests of one file. Each test moves the clock two hours on, so the windows start empty.
let google: FakeGoogle;
let clock: ReturnType<typeof freshClock>;

beforeEach(() => {
	clock = freshClock();
	google = fakeGoogle();
});
afterEach(() => vi.restoreAllMocks());

function wake(phone: string) {
	return call("wake", { phone, wake: bytes(32), enrollment: bytes(32), ttl: 30 });
}

it("limits each phone to a burst of 3, then one send every 2 seconds", async () => {
	const phone = bytes(32);
	await call("register", { phone, token: "burst-token" });
	for (let i = 0; i < PHONE_BURST; i++) expect((await wake(phone)).status).toBe(200);
	const limited = await wake(phone);
	expect(limited.status).toBe(429);
	expect(limited.headers.get("retry-after")).toBe("2");
	clock.advance(2000);
	expect((await wake(phone)).status).toBe(200);
	expect((await wake(phone)).status).toBe(429);
	expect(google.sent.length).toBe(PHONE_BURST + 1);
	await call("revoke", { phone });
});

it("limits each Mac to 30 sends a minute across its phones", async () => {
	const phones = Array.from({ length: SENDS_PER_MINUTE / PHONE_BURST }, () => bytes(32));
	for (const phone of phones) await call("register", { phone, token: `token-${phone}` });
	for (const phone of phones) {
		for (let i = 0; i < PHONE_BURST; i++) expect((await wake(phone)).status).toBe(200);
	}
	const extra = bytes(32);
	await call("register", { phone: extra, token: "extra" });
	const limited = await wake(extra);
	expect(limited.status).toBe(429);
	expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
	// Another Mac has its own limit.
	const other = bytes(32);
	await call("register", { phone: other, token: "other" }, { mac: "second" });
	expect((await call("wake", { phone: other, wake: bytes(32), enrollment: bytes(32), ttl: 30 }, { mac: "second" })).status).toBe(200);
	clock.advance(60_000);
	expect((await wake(extra)).status).toBe(200);
	for (const phone of [...phones, extra]) await call("revoke", { phone });
	await call("revoke", { phone: other }, { mac: "second" });
});

it("limits registrations and revocations to 60 an hour, but not info", async () => {
	for (let i = 0; i < CHANGES_PER_HOUR; i++) expect((await call("revoke", { phone: bytes(32) })).status).toBe(200);
	expect((await call("revoke", { phone: bytes(32) })).status).toBe(429);
	expect((await call("register", { phone: bytes(32), token: "late" })).status).toBe(429);
	// info changes nothing, so it still works.
	expect((await call("info")).status).toBe(200);
	// Wakes have their own limit.
	expect(await (await wake(bytes(32))).json()).toEqual({ result: "unknown_phone" });
	clock.advance(3_600_000);
	expect((await call("revoke", { phone: bytes(32) })).status).toBe(200);
});

it("does not count a wake that the phone's own limit refuses against the Mac", async () => {
	const busy = bytes(32);
	await call("register", { phone: busy, token: "busy" });
	for (let i = 0; i < PHONE_BURST; i++) expect((await wake(busy)).status).toBe(200);
	for (let i = 0; i < SENDS_PER_MINUTE; i++) expect((await wake(busy)).status).toBe(429);
	const phones = Array.from({ length: (SENDS_PER_MINUTE - PHONE_BURST) / PHONE_BURST }, () => bytes(32));
	for (const phone of phones) await call("register", { phone, token: `token-${phone}` });
	for (const phone of phones) {
		for (let i = 0; i < PHONE_BURST; i++) expect((await wake(phone)).status).toBe(200);
	}
	expect(google.sent.length).toBe(SENDS_PER_MINUTE);
	for (const phone of [busy, ...phones]) await call("revoke", { phone });
});
