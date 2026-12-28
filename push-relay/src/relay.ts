import { DurableObject } from "cloudflare:workers";
import type { Reply } from "./mac.ts";
import { decodeBase64Url, encodeBase64Url } from "./protocol.ts";

// The live relay between a phone and its Mac. RELAY-PROTOCOL.md describes every message, limit and code.
// It is a separate class from the push object, because an object runs one thing at a time and relayed data must not
// delay a push.
export const MAX_PHONES = 16;
export const MAX_PHONE_CONNECTIONS = 4;
export const MAX_MAC_CONNECTIONS = 16;
export const MAX_MESSAGE_BYTES = 32_768;
export const MAX_CONNECTION_BYTES = 32 * 1024 * 1024;
// Data that the other side did not confirm yet. The relay may have to keep it in memory, and cannot see how much waits.
// 16 connections with two directions keep at most 32 MiB.
export const MAX_UNCONFIRMED_BYTES = 1024 * 1024;
export const PICKUP_SECONDS = 10;
export const DAILY_UNITS = 1_000_000;
// Opening a connection costs one group. The messages take further groups, so most messages write nothing to storage.
export const UNIT_GROUP = 40;
const DAY_SECONDS = 86_400;
// Longer than a signed request stays valid (120 seconds in each direction).
const SEEN_SECONDS = 600;

export const CONTROL_PROTOCOL = "remozio.relay-control.v1";
export const DATA_PROTOCOL = "remozio.ciphertext.v1";

// The Worker verified the Mac: `name` is its secret in the environment, and `key` is the value.
export interface AllowedMac {
	name: string;
	key: string;
}

export type RelayUpgrade =
	| { kind: "control"; id: string }
	| { kind: "mac"; connection: string }
	| { kind: "phone"; phone: string; secret: string };

// What an open socket must remember while the object is not in memory.
type Attachment = { kind: "control" } | DataAttachment;
interface DataAttachment {
	kind: "mac" | "phone";
	connection: string;
	phone: string;
	// When the phone asked for the connection.
	since: number;
	// What this side sent, and the part of it that the other side did not confirm.
	bytes: number;
	unconfirmed: number;
	units: number;
}

interface Waiting {
	phone: string;
	since: number;
	// Connects the phone's socket. The Mac's side is ready then.
	accept(): void;
	refuse(response: Response): void;
}

// One object for each allowed Mac. Open sockets keep their state in their attachment, so the object can leave the
// memory while they are idle. Only a phone that waits for the Mac needs the memory, for at most 10 seconds.
export class RelayMac extends DurableObject<Record<string, unknown>> {
	private readonly sql: SqlStorage;
	private readonly waiting = new Map<string, Waiting>();

	constructor(ctx: DurableObjectState, env: Record<string, unknown>) {
		super(ctx, env);
		this.sql = ctx.storage.sql;
		this.sql.exec(`
			CREATE TABLE IF NOT EXISTS mac (name TEXT NOT NULL, key TEXT NOT NULL);
			CREATE TABLE IF NOT EXISTS phones (handle TEXT PRIMARY KEY, secret_hash TEXT NOT NULL);
			CREATE TABLE IF NOT EXISTS seen (id TEXT PRIMARY KEY, at INTEGER NOT NULL, reply TEXT);
			CREATE TABLE IF NOT EXISTS budget (name TEXT PRIMARY KEY, day INTEGER NOT NULL, used INTEGER NOT NULL);
		`);
		// The runtime answers this without waking the object.
		ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
	}

	// Allows a phone, or gives it a new secret.
	allow(mac: AllowedMac, id: string, phone: string, secretHash: string): Reply {
		this.remember(mac);
		const seen = this.takeID(id);
		if (seen !== null) return JSON.parse(seen) as Reply;
		const current = this.secretHash(phone);
		const count = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM phones").one().n;
		let reply: Reply = { status: 200, body: { result: "ok" } };
		if (current === null && count >= MAX_PHONES) {
			reply = { status: 409, body: { result: "phone_limit" } };
		} else if (current !== secretHash) {
			this.sql.exec(
				"INSERT INTO phones (handle, secret_hash) VALUES (?, ?) ON CONFLICT (handle) DO UPDATE SET secret_hash = excluded.secret_hash",
				phone,
				secretHash,
			);
			this.endPhone(phone);
		}
		this.sql.exec("UPDATE seen SET reply = ? WHERE id = ?", JSON.stringify(reply), id);
		return reply;
	}

	revoke(id: string, phone: string): void {
		// An old copy must not remove a phone that the Mac allowed again.
		if (this.takeID(id) !== null) return;
		this.sql.exec("DELETE FROM phones WHERE handle = ?", phone);
		this.sql.exec("DELETE FROM budget WHERE name = ?", phone);
		this.endPhone(phone);
	}

	// Only the Worker calls this, after it checked Access, the Mac and the format.
	override async fetch(request: Request): Promise<Response> {
		const { mac, upgrade } = JSON.parse(request.headers.get("remozio-upgrade")!) as { mac: AllowedMac; upgrade: RelayUpgrade };
		this.remember(mac);
		switch (upgrade.kind) {
			case "control":
				return this.openControl(upgrade.id);
			case "mac":
				return this.openMac(upgrade.connection);
			case "phone":
				return this.openPhone(upgrade.phone, upgrade.secret);
		}
	}

	private openControl(id: string): Response {
		if (this.takeID(id) !== null) return refusal(401, "replayed");
		for (const old of this.open("control")) old.close(4000, "replaced");
		return this.join({ kind: "control" }, ["control"], CONTROL_PROTOCOL);
	}

	// Each connection can be taken once, so an old copy of this request finds nothing.
	private openMac(connection: string): Response {
		const waiting = this.waiting.get(connection);
		if (!waiting) return refusal(404, "unknown_connection");
		this.waiting.delete(connection);
		const response = this.join(
			{ kind: "mac", connection, phone: waiting.phone, since: waiting.since, bytes: 0, unconfirmed: 0, units: 0 },
			[`connection:${connection}`],
			DATA_PROTOCOL,
		);
		waiting.accept();
		return response;
	}

	private async openPhone(phone: string, secret: string): Promise<Response> {
		const hash = encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", decodeBase64Url(secret)!)));
		// From here to the message to the Mac there is no await, so the limits cannot be raced.
		if (this.secretHash(phone) !== hash) return refusal(403, "phone_not_allowed");
		const control = this.open("control")[0];
		if (!control) return refusal(503, "mac_offline");
		const places = [
			...this.open().map(attachment).flatMap((each) => (each.kind === "phone" ? [each] : [])),
			...[...this.waiting].map(([connection, each]) => ({ connection, phone: each.phone, since: each.since })),
		];
		// A phone that lost its network cannot close its connection, so its oldest one gives way.
		const own = places.filter((each) => each.phone === phone).sort((a, b) => a.since - b.since);
		const replaced = own.length >= MAX_PHONE_CONNECTIONS ? own[0] : undefined;
		if (!replaced && places.length >= MAX_MAC_CONNECTIONS) return refusal(429, "too_many_connections");
		if (!this.takeUnits(phone)) {
			const wait = DAY_SECONDS - (Math.floor(Date.now() / 1000) % DAY_SECONDS);
			return refusal(429, "daily_limit", { "retry-after": String(wait) });
		}
		if (replaced) {
			this.stopWaiting(replaced.connection, refusal(409, "replaced"));
			this.end(replaced.connection, 4000, "replaced");
		}

		const since = Date.now();
		const connection = encodeBase64Url(crypto.getRandomValues(new Uint8Array(16)));
		return new Promise((resolve) => {
			const timer = setTimeout(() => {
				this.waiting.delete(connection);
				resolve(refusal(504, "mac_did_not_answer"));
			}, PICKUP_SECONDS * 1000);
			this.waiting.set(connection, {
				phone,
				since,
				accept: () => {
					clearTimeout(timer);
					const state: Attachment = { kind: "phone", connection, phone, since, bytes: 0, unconfirmed: 0, units: 0 };
					resolve(this.join(state, [`connection:${connection}`, `phone:${phone}`], DATA_PROTOCOL));
				},
				refuse: (response) => {
					clearTimeout(timer);
					resolve(response);
				},
			});
			control.send(JSON.stringify({ type: "open", connection, phone }));
		});
	}

	// There is no await in here, so messages keep their order.
	override webSocketMessage(socket: WebSocket, message: string | ArrayBuffer): void {
		if (!this.macStillAllowed()) {
			for (const each of this.open()) each.close(1008, "mac_not_allowed");
			return;
		}
		const state = attachment(socket);
		if (state.kind === "control") return socket.close(1008, "unexpected_message");
		const confirmed = typeof message === "string" ? confirmedBytes(message) : 0;
		if (confirmed === null) return this.end(state.connection, 1003, "text_not_allowed");
		if (typeof message !== "string" && message.byteLength > MAX_MESSAGE_BYTES) return this.end(state.connection, 1009, "message_too_large");
		const peer = this.open(`connection:${state.connection}`).find((each) => attachment(each).kind !== state.kind);
		if (!peer) return this.end(state.connection, 1000, "peer_closed");
		const other = attachment(peer) as DataAttachment;
		if (typeof message === "string") {
			if (confirmed > other.unconfirmed) return this.end(state.connection, 1008, "unexpected_message");
			other.unconfirmed -= confirmed;
			peer.serializeAttachment(other);
		} else {
			state.bytes += message.byteLength;
			state.unconfirmed += message.byteLength;
			if (state.bytes + other.bytes > MAX_CONNECTION_BYTES) return this.end(state.connection, 4001, "data_limit");
			if (state.unconfirmed > MAX_UNCONFIRMED_BYTES) return this.end(state.connection, 4003, "not_confirmed");
		}
		if (state.units === 0) {
			if (!this.takeUnits(state.phone)) return this.end(state.connection, 4002, "daily_limit");
			state.units = UNIT_GROUP;
		}
		state.units -= 1;
		socket.serializeAttachment(state);
		peer.send(message);
	}

	override webSocketClose(socket: WebSocket): void {
		const state = attachment(socket);
		if (state.kind !== "control") this.end(state.connection, 1000, "peer_closed");
	}

	override webSocketError(socket: WebSocket): void {
		this.webSocketClose(socket);
	}

	private join(state: Attachment, tags: string[], protocol: string): Response {
		const { 0: client, 1: server } = new WebSocketPair();
		this.ctx.acceptWebSocket(server, tags);
		server.serializeAttachment(state);
		return new Response(null, { status: 101, webSocket: client, headers: { "sec-websocket-protocol": protocol } });
	}

	private open(tag?: string): WebSocket[] {
		return this.ctx.getWebSockets(tag).filter((each) => each.readyState === WebSocket.OPEN);
	}

	private end(connection: string, code: number, reason: string): void {
		for (const each of this.open(`connection:${connection}`)) each.close(code, reason);
	}

	private stopWaiting(connection: string, response: Response): void {
		this.waiting.get(connection)?.refuse(response);
		this.waiting.delete(connection);
	}

	private endPhone(phone: string): void {
		for (const [connection, waiting] of this.waiting) {
			if (waiting.phone === phone) this.stopWaiting(connection, refusal(403, "phone_not_allowed"));
		}
		for (const each of this.open(`phone:${phone}`)) {
			this.end((attachment(each) as DataAttachment).connection, 1008, "phone_not_allowed");
		}
	}

	private remember(mac: AllowedMac): void {
		if (this.sql.exec("SELECT 1 FROM mac").toArray().length > 0) return;
		this.sql.exec("INSERT INTO mac (name, key) VALUES (?, ?)", mac.name, mac.key);
	}

	// Sockets stay open when the owner removes a Mac, so each message checks this.
	private macStillAllowed(): boolean {
		const mac = this.sql.exec<{ name: string; key: string }>("SELECT name, key FROM mac").one();
		const value = this.env[mac.name];
		return typeof value === "string" && value.trim() === mac.key;
	}

	private secretHash(phone: string): string | null {
		const row = this.sql.exec<{ secret_hash: string }>("SELECT secret_hash FROM phones WHERE handle = ?", phone).toArray()[0];
		return row?.secret_hash ?? null;
	}

	// Returns null for a new id. For a repeated one, returns the first reply.
	private takeID(id: string): string | null {
		const now = Math.floor(Date.now() / 1000);
		this.sql.exec("DELETE FROM seen WHERE at < ?", now - SEEN_SECONDS);
		const row = this.sql.exec<{ reply: string | null }>("SELECT reply FROM seen WHERE id = ?", id).toArray()[0];
		if (row) return row.reply ?? "";
		this.sql.exec("INSERT INTO seen (id, at) VALUES (?, ?)", id, now);
		return null;
	}

	// Takes one group of units from the budgets of the phone and the Mac, or nothing when one of them is used up.
	private takeUnits(phone: string): boolean {
		const day = Math.floor(Date.now() / 1000 / DAY_SECONDS);
		const macs = Object.keys(this.env).filter((name) => name.startsWith("MAC_KEY_")).length;
		const macLimit = Math.floor(DAILY_UNITS / Math.max(1, macs));
		const budgets = [
			{ name: "mac", limit: macLimit },
			{ name: phone, limit: Math.floor(macLimit / 4) },
		].map((budget) => {
			const row = this.sql.exec<{ day: number; used: number }>("SELECT day, used FROM budget WHERE name = ?", budget.name).toArray()[0];
			return { ...budget, used: (row?.day === day ? row.used : 0) + UNIT_GROUP };
		});
		if (budgets.some((budget) => budget.used > budget.limit)) return false;
		for (const { name, used } of budgets) {
			this.sql.exec(
				"INSERT INTO budget (name, day, used) VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET day = excluded.day, used = excluded.used",
				name,
				day,
				used,
			);
		}
		return true;
	}
}

export function refusal(status: number, error: string, headers: Record<string, string> = {}): Response {
	return Response.json({ error }, { status, headers: { "cache-control": "no-store", ...headers } });
}

// Reads {"type": "read", "bytes": <n>}, the only text on a data connection. Returns null for any other text.
function confirmedBytes(text: string): number | null {
	if (text.length > 100) return null;
	try {
		const { type, bytes } = JSON.parse(text) as { type?: unknown; bytes?: unknown };
		return type === "read" && typeof bytes === "number" && Number.isSafeInteger(bytes) && bytes > 0 ? bytes : null;
	} catch {
		return null;
	}
}

function attachment(socket: WebSocket): Attachment {
	return socket.deserializeAttachment() as Attachment;
}
