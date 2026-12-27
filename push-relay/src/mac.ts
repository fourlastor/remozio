import { DurableObject } from "cloudflare:workers";
import { ConfigurationError, parseServiceAccount, send, type SendResult } from "./fcm.ts";
import { decodeBase64, decodeBase64Url, encodeBase64, type RelayRequest } from "./protocol.ts";

// Limits. They are constants on purpose: no build has a setting for them.
export const MAX_PHONES = 16;
export const SEEN_SECONDS = 600;
export const SENDS_PER_MINUTE = 30;
export const SENDS_PER_HOUR = 300;
export const CHANGES_PER_HOUR = 60;
export const PHONE_BURST = 3;
export const PHONE_REFILL_PER_SECOND = 0.5;
const CHALLENGE_TTL_SECONDS = 30;

export interface Reply {
	status: number;
	body: Record<string, unknown>;
	retryAfter?: number;
}

export interface MacEnv {
	ANDROID_PACKAGE: string;
	FCM_SERVICE_ACCOUNT: string;
	TOKEN_KEY: string;
}

// One object per allowed Mac, named by the Mac key's fingerprint. A phone handle only exists inside the object of
// the Mac that registered it. Each storage step below runs without an await in it, so another request of the same
// Mac cannot interleave inside a step, and rate limits cannot be raced. A request can still interleave while another
// one waits for FCM. So a revoke deletes the token before its reply, but a wake that was already on its way to FCM
// can still reach the phone after the Mac has the revoke's reply. That is acceptable: a wake is only a hint, and the
// phone fetches requests only over its own channel to the Mac.
export class PushRelayMac extends DurableObject<MacEnv> {
	private readonly sql: SqlStorage;

	constructor(ctx: DurableObjectState, env: MacEnv) {
		super(ctx, env);
		this.sql = ctx.storage.sql;
		this.sql.exec(`
			CREATE TABLE IF NOT EXISTS phones (
				handle TEXT PRIMARY KEY,
				token BLOB NOT NULL,
				created_at INTEGER NOT NULL,
				last_sent_at INTEGER,
				tokens REAL NOT NULL,
				tokens_at INTEGER NOT NULL
			);
			CREATE TABLE IF NOT EXISTS seen (
				id TEXT PRIMARY KEY,
				at INTEGER NOT NULL,
				status INTEGER NOT NULL,
				body TEXT NOT NULL
			);
			CREATE TABLE IF NOT EXISTS counters (
				name TEXT PRIMARY KEY,
				window INTEGER NOT NULL,
				count INTEGER NOT NULL
			);
		`);
	}

	async handle(fingerprint: string, request: RelayRequest, nowMs: number): Promise<Reply> {
		const nowSeconds = Math.floor(nowMs / 1000);
		this.sql.exec("DELETE FROM seen WHERE at < ?", nowSeconds - SEEN_SECONDS);
		// A repeated request gets the reply of the first one and changes nothing.
		const previous = this.sql.exec<{ status: number; body: string }>(
			"SELECT status, body FROM seen WHERE id = ?",
			request.id,
		).toArray()[0];
		if (previous) {
			// Status 0 marks a request that is still running. Its sender asks again shortly.
			if (previous.status === 0) return { status: 429, body: { error: "in_progress" }, retryAfter: 1 };
			return { status: previous.status, body: JSON.parse(previous.body) };
		}
		// The id is taken before any await, so a parallel request with the same id cannot send a second time.
		this.sql.exec("INSERT INTO seen (id, at, status, body) VALUES (?, ?, 0, '{}')", request.id, nowSeconds);

		let reply: Reply;
		try {
			reply = await this.run(fingerprint, request, nowMs, nowSeconds);
		} catch (error) {
			this.sql.exec("DELETE FROM seen WHERE id = ?", request.id);
			if (error instanceof ConfigurationError) {
				return { status: 500, body: { error: "relay_misconfigured" } };
			}
			throw error;
		}
		// Only final answers are remembered. A failed or limited request may be sent again with the same id.
		if (reply.status === 200 || reply.status === 409) {
			this.sql.exec(
				"UPDATE seen SET status = ?, body = ? WHERE id = ?",
				reply.status,
				JSON.stringify(reply.body),
				request.id,
			);
		} else {
			this.sql.exec("DELETE FROM seen WHERE id = ?", request.id);
		}
		return reply;
	}

	private async run(fingerprint: string, request: RelayRequest, nowMs: number, nowSeconds: number): Promise<Reply> {
		switch (request.op) {
			// `info` changes nothing and sends nothing, so it uses no budget.
			case "info": {
				const account = parseServiceAccount(this.env.FCM_SERVICE_ACCOUNT);
				await tokenKey(this.env.TOKEN_KEY);
				return {
					status: 200,
					body: { result: "ok", project_id: account.projectId, package: this.env.ANDROID_PACKAGE },
				};
			}
			case "register": {
				const key = await tokenKey(this.env.TOKEN_KEY);
				const token = await encrypt(key, fingerprint, request.phone, request.token);
				// From here on there is no await, so the phone count cannot be raced.
				const limited = this.consumeMacLimit(request.op, nowSeconds);
				if (limited !== null) return limited;
				const exists = this.phone(request.phone) !== null;
				if (!exists) {
					const count = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM phones").one().n;
					if (count >= MAX_PHONES) return { status: 409, body: { result: "phone_limit" } };
				}
				this.sql.exec(
					`INSERT INTO phones (handle, token, created_at, tokens, tokens_at) VALUES (?, ?, ?, ?, ?)
					 ON CONFLICT (handle) DO UPDATE SET token = excluded.token`,
					request.phone,
					token,
					nowMs,
					PHONE_BURST,
					nowMs,
				);
				return { status: 200, body: { result: "ok" } };
			}
			case "revoke": {
				const limited = this.consumeMacLimit(request.op, nowSeconds);
				if (limited !== null) return limited;
				this.sql.exec("DELETE FROM phones WHERE handle = ?", request.phone);
				return { status: 200, body: { result: "ok" } };
			}
			case "challenge":
			case "wake": {
				const phone = this.phone(request.phone);
				if (phone === null) return { status: 200, body: { result: "unknown_phone" } };
				// The phone's own limit comes first, so a send that it refuses uses none of the Mac's budget.
				const tokens = this.phoneTokens(phone, nowMs);
				if (tokens < 1) {
					const wait = Math.ceil((1 - tokens) / PHONE_REFILL_PER_SECOND);
					return { status: 429, body: { error: "rate_limited" }, retryAfter: wait };
				}
				const limited = this.consumeMacLimit(request.op, nowSeconds);
				if (limited !== null) return limited;
				this.sql.exec("UPDATE phones SET tokens = ?, tokens_at = ? WHERE handle = ?", tokens - 1, nowMs, request.phone);
				const account = parseServiceAccount(this.env.FCM_SERVICE_ACCOUNT);
				const key = await tokenKey(this.env.TOKEN_KEY);
				let token: string;
				try {
					token = await decrypt(key, fingerprint, request.phone, phone.token);
				} catch {
					// TOKEN_KEY changed since the phone registered. The Mac registers the phone again.
					return this.sendReply(request.phone, { kind: "unregistered" }, nowMs);
				}
				const result = await send(account, {
					token,
					packageName: this.env.ANDROID_PACKAGE,
					...(request.op === "wake"
						? {
								data: { wake_v1: standard(request.wake), enrollment_v1: standard(request.enrollment) },
								priority: "HIGH" as const,
								ttlSeconds: request.ttl,
							}
						: {
								data: {
									candidate_v1: standard(request.candidate),
									token_challenge_v1: standard(request.challenge),
									enrollment_v1: standard(request.enrollment),
								},
								priority: "NORMAL" as const,
								ttlSeconds: CHALLENGE_TTL_SECONDS,
							}),
				});
				return this.sendReply(request.phone, result, nowMs);
			}
		}
	}

	private sendReply(handle: string, result: SendResult, nowMs: number): Reply {
		switch (result.kind) {
			case "sent":
				this.sql.exec("UPDATE phones SET last_sent_at = ? WHERE handle = ?", nowMs, handle);
				return { status: 200, body: { result: "sent" } };
			case "unregistered":
			case "wrong_project":
				// The token no longer works. The Mac asks the phone to register again.
				this.sql.exec("DELETE FROM phones WHERE handle = ?", handle);
				return { status: 200, body: { result: result.kind } };
			case "failed":
				return { status: 502, body: { error: "fcm_error" }, retryAfter: result.retryAfterSeconds };
		}
	}

	private phone(handle: string): { token: ArrayBuffer; tokens: number; tokens_at: number } | null {
		return (
			this.sql
				.exec<{ token: ArrayBuffer; tokens: number; tokens_at: number }>(
					"SELECT token, tokens, tokens_at FROM phones WHERE handle = ?",
					handle,
				)
				.toArray()[0] ?? null
		);
	}

	// Each phone has a small bucket: a burst of 3 sends, refilled at one send every 2 seconds.
	// Returns the sends available now. A send may go when it is at least 1.
	private phoneTokens(phone: { tokens: number; tokens_at: number }, nowMs: number): number {
		const elapsed = Math.max(0, nowMs - phone.tokens_at) / 1000;
		return Math.min(PHONE_BURST, phone.tokens + elapsed * PHONE_REFILL_PER_SECOND);
	}

	// Fixed windows for the whole Mac. Returns null when the request may go on.
	private consumeMacLimit(op: Exclude<RelayRequest["op"], "info">, nowSeconds: number): Reply | null {
		const windows =
			op === "wake" || op === "challenge"
				? [
						{ name: "sends_minute", seconds: 60, limit: SENDS_PER_MINUTE },
						{ name: "sends_hour", seconds: 3600, limit: SENDS_PER_HOUR },
					]
				: [{ name: "changes_hour", seconds: 3600, limit: CHANGES_PER_HOUR }];
		const counts = windows.map((w) => {
			const window = Math.floor(nowSeconds / w.seconds);
			const row = this.sql
				.exec<{ window: number; count: number }>("SELECT window, count FROM counters WHERE name = ?", w.name)
				.toArray()[0];
			return { ...w, window, count: row && row.window === window ? row.count : 0 };
		});
		const full = counts.find((c) => c.count >= c.limit);
		if (full) {
			const wait = (full.window + 1) * full.seconds - nowSeconds;
			return { status: 429, body: { error: "rate_limited" }, retryAfter: wait };
		}
		for (const c of counts) {
			this.sql.exec(
				`INSERT INTO counters (name, window, count) VALUES (?, ?, 1)
				 ON CONFLICT (name) DO UPDATE SET window = excluded.window, count = ?`,
				c.name,
				c.window,
				c.count + 1,
			);
		}
		return null;
	}
}

// The protocol uses base64url. The phone expects standard padded base64 in FCM data.
function standard(value: string): string {
	return encodeBase64(decodeBase64Url(value)!);
}

async function tokenKey(secret: string): Promise<CryptoKey> {
	const raw = typeof secret === "string" ? decodeBase64(secret) : null;
	if (raw === null || raw.length !== 32) {
		throw new ConfigurationError("TOKEN_KEY must be 32 random bytes in base64");
	}
	return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

// The stored value is a 12-byte IV followed by the AES-GCM ciphertext. The Mac and the handle are bound as
// additional data, so a stored token cannot be moved to another row.
async function encrypt(key: CryptoKey, fingerprint: string, handle: string, token: string): Promise<ArrayBuffer> {
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const additionalData = new TextEncoder().encode(`${fingerprint}:${handle}`);
	const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, new TextEncoder().encode(token));
	const stored = new Uint8Array(12 + sealed.byteLength);
	stored.set(iv);
	stored.set(new Uint8Array(sealed), 12);
	return stored.buffer;
}

async function decrypt(key: CryptoKey, fingerprint: string, handle: string, stored: ArrayBuffer): Promise<string> {
	const bytes = new Uint8Array(stored);
	const additionalData = new TextEncoder().encode(`${fingerprint}:${handle}`);
	const opened = await crypto.subtle.decrypt(
		{ name: "AES-GCM", iv: bytes.slice(0, 12), additionalData },
		key,
		bytes.slice(12),
	);
	return new TextDecoder().decode(opened);
}
