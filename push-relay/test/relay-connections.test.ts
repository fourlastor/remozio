import { evictDurableObject, reset, runInDurableObject } from "cloudflare:test";
import { exports } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decodeBase64Url, encodeBase64Url, hex } from "../src/protocol.ts";
import {
	bytes, call, fakeGoogle, freshClock, macFingerprint, macUpgrade, phoneUpgrade, sha256, socket,
	type CallOptions, type MacName, type Phone, type Socket,
} from "./helpers.ts";

let clock: ReturnType<typeof freshClock>;
const opened: Socket[] = [];

beforeEach(() => {
	clock = freshClock();
	fakeGoogle();
});
afterEach(async () => {
	for (const each of opened.splice(0)) each.close();
	vi.restoreAllMocks();
	await reset();
});

function keep(value: Socket): Socket {
	opened.push(value);
	return value;
}

async function object(name: MacName = "mac") {
	const namespace = exports.RelayMac;
	return namespace.get(namespace.idFromName(hex(decodeBase64Url(await macFingerprint(name))!)));
}

async function allowed(options: CallOptions = {}): Promise<Phone> {
	const phone = { handle: bytes(32), secret: bytes(32), mac: options.mac };
	const response = await call("relay-allow", { phone: phone.handle, secret_hash: await sha256(phone.secret) }, options);
	expect(response.status).toBe(200);
	return phone;
}

async function control(name?: MacName): Promise<Socket> {
	return keep(socket(await macUpgrade("mac", {}, { mac: name })));
}

// The Mac takes the next phone, as the real one does.
async function connect(phone: Phone, mac: Socket): Promise<{ phone: Socket; mac: Socket }> {
	const waiting = phoneUpgrade(phone);
	const open = JSON.parse(await mac.next()) as { type: string; connection: string; phone: string };
	expect(open).toEqual({ type: "open", connection: expect.any(String), phone: phone.handle });
	const side = keep(socket(await macUpgrade("mac-connection", { connection: open.connection }, { mac: phone.mac })));
	return { mac: side, phone: keep(socket(await waiting)) };
}

// What a side sends after it read data.
function read(bytes: number): string {
	return JSON.stringify({ type: "read", bytes });
}

async function refusal(response: Response): Promise<string> {
	return `${response.status} ${((await response.json()) as { error: string }).error}`;
}

describe("a relayed connection", () => {
	it("passes data unchanged and in order, both ways", async () => {
		const pair = await connect(await allowed(), await control());
		const sent = [bytes(1), bytes(32_768), bytes(500)];
		for (const each of sent) pair.phone.send(decodeBase64Url(each)!);
		for (const each of sent) expect(await pair.mac.next()).toBe(each);
		pair.mac.send(decodeBase64Url(sent[2]!)!);
		expect(await pair.phone.next()).toBe(sent[2]);
	});

	it("still works after the object left the memory", async () => {
		const mac = await control();
		const phone = await allowed();
		const pair = await connect(phone, mac);
		await evictDurableObject(await object());
		const sent = bytes(64), answer = bytes(64);
		pair.phone.send(decodeBase64Url(sent)!);
		expect(await pair.mac.next()).toBe(sent);
		pair.mac.send(decodeBase64Url(answer)!);
		expect(await pair.phone.next()).toBe(answer);
		await evictDurableObject(await object());
		await connect(phone, mac);
	});

	it("keeps two phones apart", async () => {
		const mac = await control();
		const first = await connect(await allowed(), mac), second = await connect(await allowed(), mac);
		const one = bytes(32), two = bytes(32);
		second.phone.send(decodeBase64Url(two)!);
		first.phone.send(decodeBase64Url(one)!);
		expect(await first.mac.next()).toBe(one);
		expect(await second.mac.next()).toBe(two);
	});

	it.each(["phone", "mac"] as const)("ends for both when the %s closes", async (side) => {
		const pair = await connect(await allowed(), await control());
		pair[side].close();
		expect(await pair[side === "phone" ? "mac" : "phone"].closed).toBe("1000 peer_closed");
	});

	it("answers the Mac's ping", async () => {
		const mac = await control();
		mac.send("ping");
		expect(await mac.next()).toBe("pong");
	});
});

describe("a Mac that is not there", () => {
	it("is reported at once without a control connection", async () => {
		expect(await refusal(await phoneUpgrade(await allowed({ mac: "second" })))).toBe("503 mac_offline");
	});

	it("costs the phone nothing from its daily budget", async () => {
		const phone = await allowed();
		// One group of 40 units is left.
		await runInDurableObject(await object(), (_, state) => {
			state.storage.sql.exec("INSERT INTO budget (name, day, used) VALUES (?, ?, 124960)", phone.handle, Math.floor(Date.now() / 86_400_000));
		});
		for (let i = 0; i < 2; i++) expect(await refusal(await phoneUpgrade(phone))).toBe("503 mac_offline");
		await connect(phone, await control());
	});

	it("is reported after 10 seconds when it does not answer", async () => {
		const mac = await control();
		const phone = await allowed();
		const waiting = phoneUpgrade(phone);
		const { connection } = JSON.parse(await mac.next()) as { connection: string };
		expect(await refusal(await waiting)).toBe("504 mac_did_not_answer");
		expect(await refusal(await macUpgrade("mac-connection", { connection }))).toBe("404 unknown_connection");
	}, 15_000);

	it("gets the phones on its newest control connection", async () => {
		const old = await control();
		const current = await control();
		expect(await old.closed).toBe("4000 replaced");
		await connect(await allowed(), current);
	});
});

describe("who may connect", () => {
	it("refuses a phone that is unknown, has another secret or belongs to another Mac", async () => {
		await control();
		const phone = await allowed();
		expect(await refusal(await phoneUpgrade({ ...phone, secret: bytes(32) }))).toBe("403 phone_not_allowed");
		expect(await refusal(await phoneUpgrade({ ...phone, handle: bytes(32) }))).toBe("403 phone_not_allowed");
		expect(await refusal(await phoneUpgrade({ ...phone, mac: "second" }))).toBe("403 phone_not_allowed");
		expect(await refusal(await phoneUpgrade({ ...phone, mac: "other" }))).toBe("403 mac_not_allowed");
		// The first 8 bytes find the Mac's key. The other 24 must match too.
		const similar = decodeBase64Url(await macFingerprint())!;
		similar[31]! ^= 1;
		expect(await refusal(await phoneUpgrade(phone, { fingerprint: encodeBase64Url(similar) }))).toBe("403 mac_not_allowed");
	});

	it("refuses a Mac that is not allowed, signs another path or repeats an upgrade", async () => {
		expect(await refusal(await macUpgrade("mac", {}, { mac: "other" }))).toBe("403 mac_not_allowed");
		expect(await refusal(await macUpgrade("mac", {}, { signPath: "/v1/relay/mac-connection" }))).toBe("401 bad_signature");
		expect(await refusal(await macUpgrade("mac", {}, { ts: Math.floor(Date.now() / 1000) - 121 }))).toBe("401 bad_time");
		const id = bytes(16);
		keep(socket(await macUpgrade("mac", {}, { id })));
		expect(await refusal(await macUpgrade("mac", {}, { id }))).toBe("401 replayed");
	});

	it("does not let one Mac take a phone of another Mac", async () => {
		const mac = await control();
		const waiting = phoneUpgrade(await allowed());
		const { connection } = JSON.parse(await mac.next()) as { connection: string };
		expect(await refusal(await macUpgrade("mac-connection", { connection }, { mac: "second" }))).toBe("404 unknown_connection");
		keep(socket(await macUpgrade("mac-connection", { connection })));
		keep(socket(await waiting));
	});

	it("needs Cloudflare Access for the relay, and not for push", async () => {
		const phone = await allowed();
		expect(await refusal(await phoneUpgrade(phone, { access: false }))).toBe("403 access_required");
		expect(await refusal(await macUpgrade("mac", {}, { access: false }))).toBe("403 access_required");
		const allow = await call("relay-allow", { phone: bytes(32), secret_hash: bytes(32) }, { access: false });
		expect(await refusal(allow)).toBe("403 access_required");
		expect(await (await call("info")).json()).toMatchObject({ result: "ok", relay: "ready" });
		expect(await (await call("info", {}, { access: false })).json()).toMatchObject({ result: "ok", relay: "needs_access" });
		expect((await call("register", { phone: bytes(32), token: "token" }, { access: false })).status).toBe(200);
	});

	it("refuses a request that is not the expected upgrade", async () => {
		const phone = await allowed();
		expect(await refusal(await phoneUpgrade(phone, { protocol: "chat" }))).toBe("400 bad_request");
		expect(await refusal(await call("relay/phone", {}, { method: "GET" }))).toBe("426 upgrade_required");
		for (const path of ["relay/other", "relay/constructor"]) {
			expect(await refusal(await call(path, {}, { method: "GET" }))).toBe("404 not_found");
		}
	});
});

describe("removing a phone or a Mac", () => {
	it("revoke ends the phone's connections and access, and leaves other phones alone", async () => {
		const mac = await control();
		const phone = await allowed();
		const other = await connect(await allowed(), mac);
		const pair = await connect(phone, mac);
		expect((await call("revoke", { phone: phone.handle })).status).toBe(200);
		expect(await pair.phone.closed).toBe("1008 phone_not_allowed");
		expect(await pair.mac.closed).toBe("1008 phone_not_allowed");
		expect(await refusal(await phoneUpgrade(phone))).toBe("403 phone_not_allowed");
		const data = bytes(8);
		other.phone.send(decodeBase64Url(data)!);
		expect(await other.mac.next()).toBe(data);
	});

	it("revoke also refuses a phone that waits for the Mac", async () => {
		const mac = await control();
		const phone = await allowed();
		const waiting = phoneUpgrade(phone);
		await mac.next();
		await call("revoke", { phone: phone.handle });
		expect(await refusal(await waiting)).toBe("403 phone_not_allowed");
	});

	it("an old copy of relay-allow cannot bring a revoked phone back", async () => {
		await control();
		const id = bytes(16), ts = Math.floor(Date.now() / 1000), secret = bytes(32), handle = bytes(32);
		const fields = { phone: handle, secret_hash: await sha256(secret) };
		expect((await call("relay-allow", fields, { id, ts })).status).toBe(200);
		await call("revoke", { phone: handle });
		expect((await call("relay-allow", fields, { id, ts })).status).toBe(200);
		expect(await refusal(await phoneUpgrade({ handle, secret }))).toBe("403 phone_not_allowed");
	});

	it("an old copy of revoke cannot remove a phone that was allowed again", async () => {
		const mac = await control();
		const phone = await allowed();
		const id = bytes(16);
		await call("revoke", { phone: phone.handle }, { id });
		await call("relay-allow", { phone: phone.handle, secret_hash: await sha256(phone.secret) });
		expect((await call("revoke", { phone: phone.handle }, { id })).status).toBe(200);
		await connect(phone, mac);
	});

	it("a new secret replaces the old one and ends its connections", async () => {
		const mac = await control();
		const phone = await allowed();
		const pair = await connect(phone, mac);
		const secret = bytes(32);
		await call("relay-allow", { phone: phone.handle, secret_hash: await sha256(secret) });
		expect(await pair.phone.closed).toBe("1008 phone_not_allowed");
		expect(await refusal(await phoneUpgrade(phone))).toBe("403 phone_not_allowed");
		await connect({ ...phone, secret }, mac);
	});

	it("a removed Mac's open connections pass nothing more", async () => {
		const mac = await control();
		const pair = await connect(await allowed(), mac);
		await evictDurableObject(await object());
		// The owner deletes the secret MAC_KEY_…. The object then starts again with the new settings.
		await runInDurableObject(await object(), (instance) => {
			(instance as unknown as { env: object }).env = {};
		});
		pair.phone.send(new Uint8Array(8));
		expect(await pair.phone.closed).toBe("1008 mac_not_allowed");
		expect(await pair.mac.closed).toBe("1008 mac_not_allowed");
		expect(await mac.closed).toBe("1008 mac_not_allowed");
	});
});

describe("limits", () => {
	it("a phone has 4 connections, and a new one takes the place of its oldest", async () => {
		const mac = await control();
		const phone = await allowed();
		const other = await connect(await allowed(), mac);
		const pairs = [];
		for (let i = 0; i < 4; i++) {
			clock.advance(1000);
			pairs.push(await connect(phone, mac));
		}
		clock.advance(1000);
		pairs.push(await connect(phone, mac));
		expect(await pairs[0]!.phone.closed).toBe("4000 replaced");
		expect(await pairs[0]!.mac.closed).toBe("4000 replaced");
		for (const each of [other, ...pairs.slice(1)]) {
			const data = bytes(8);
			each.phone.send(decodeBase64Url(data)!);
			expect(await each.mac.next()).toBe(data);
		}
	});

	it("a phone that gave up while it waited for the Mac does not keep its place", async () => {
		const mac = await control();
		const phone = await allowed();
		const waiting = [];
		for (let i = 0; i < 4; i++) {
			waiting.push(phoneUpgrade(phone));
			await mac.next();
			clock.advance(1000);
		}
		await connect(phone, mac);
		expect(await refusal(await waiting[0]!)).toBe("409 replaced");
		await call("revoke", { phone: phone.handle });
		await Promise.all(waiting);
	});

	it("a Mac has 16 connections over all its phones", async () => {
		const mac = await control();
		for (let i = 0; i < 4; i++) {
			const phone = await allowed();
			for (let j = 0; j < 4; j++) await connect(phone, mac);
		}
		const late = await allowed();
		expect(await refusal(await phoneUpgrade(late))).toBe("429 too_many_connections");
		opened.find((each) => each !== mac)!.close();
		await vi.waitFor(async () => connect(late, mac));
	});

	it("a Mac has 16 phones", async () => {
		for (let i = 0; i < 16; i++) await allowed();
		const response = await call("relay-allow", { phone: bytes(32), secret_hash: bytes(32) });
		expect(response.status).toBe(409);
		expect(await response.json()).toEqual({ result: "phone_limit" });
	});

	it("ends a connection with a message over 32 KiB, or with text", async () => {
		const mac = await control();
		const phone = await allowed();
		const large = await connect(phone, mac);
		large.phone.send(new Uint8Array(32_769));
		expect(await large.phone.closed).toBe("1009 message_too_large");
		expect(await large.mac.closed).toBe("1009 message_too_large");
		const text = await connect(phone, mac);
		text.mac.send("hello");
		expect(await text.phone.closed).toBe("1003 text_not_allowed");
	});

	it("ends a connection after 32 MiB in both directions together", async () => {
		const pair = await connect(await allowed(), await control());
		const chunk = new Uint8Array(32_768);
		for (let i = 0; i < 512; i++) {
			pair.phone.send(chunk);
			await pair.mac.next();
			pair.mac.send(read(chunk.length));
			await pair.phone.next();
			pair.mac.send(chunk);
			await pair.phone.next();
			pair.phone.send(read(chunk.length));
			await pair.mac.next();
		}
		pair.phone.send(new Uint8Array(1));
		expect(await pair.phone.closed).toBe("4001 data_limit");
	});

	it.each(["phone", "mac"] as const)("ends a connection when the %s sends over 1 MiB that the other side did not confirm", async (side) => {
		const pair = await connect(await allowed(), await control());
		const from = pair[side], to = pair[side === "phone" ? "mac" : "phone"];
		const chunk = new Uint8Array(32_768);
		for (let i = 0; i < 32; i++) from.send(chunk);
		for (let i = 0; i < 32; i++) await to.next();
		to.send(read(chunk.length));
		expect(await from.next()).toBe(read(chunk.length));
		from.send(chunk);
		await to.next();
		// The other direction has its own window.
		to.send(chunk);
		await from.next();
		from.send(new Uint8Array(1));
		expect(await from.closed).toBe("4003 not_confirmed");
		expect(await to.closed).toBe("4003 not_confirmed");
	});

	it("ends a connection that confirms more than it got", async () => {
		const mac = await control();
		const phone = await allowed();
		for (const bytes of [11, -1, 0, 0.5]) {
			const pair = await connect(phone, mac);
			pair.phone.send(new Uint8Array(10));
			await pair.mac.next();
			pair.mac.send(read(bytes));
			expect(await pair.phone.closed).toBe(bytes === 11 ? "1008 unexpected_message" : "1003 text_not_allowed");
		}
	});

	it("counts confirmations in the daily budget", async () => {
		const pair = await connect(await allowed(), await control());
		pair.phone.send(new Uint8Array(100));
		await pair.mac.next();
		await runInDurableObject(await object(), (_, state) => {
			state.storage.sql.exec("UPDATE budget SET used = 125000 WHERE name != 'mac'");
		});
		pair.mac.send(read(1));
		expect(await pair.mac.closed).toBe("4002 daily_limit");
	});

	it("stops a phone at its daily budget, and lets other phones and the next day go on", async () => {
		const mac = await control();
		const phone = await allowed();
		const pair = await connect(phone, mac);
		// Two allowed Macs share 1,000,000 units, and one phone gets a quarter of 500,000. One group of 40
		// is left.
		await runInDurableObject(await object(), (_, state) => {
			state.storage.sql.exec("UPDATE budget SET used = 124960 WHERE name = ?", phone.handle);
		});
		for (let i = 0; i < 40; i++) {
			pair.phone.send(new Uint8Array(1));
			await pair.mac.next();
		}
		pair.phone.send(new Uint8Array(1));
		expect(await pair.phone.closed).toBe("4002 daily_limit");
		const refused = await phoneUpgrade(phone);
		expect(Number(refused.headers.get("retry-after"))).toBe(86_400 - (Math.floor(Date.now() / 1000) % 86_400));
		expect(await refusal(refused)).toBe("429 daily_limit");
		await connect(await allowed(), mac);
		clock.advance(24 * 3_600_000);
		await connect(phone, mac);
	});
});
