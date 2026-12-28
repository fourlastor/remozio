import { allowedMac, secretName, signedBytes, verifySignature, type MacKey } from "./auth.ts";
import { PushRelayMac, type Reply } from "./mac.ts";
import {
	BadRequest, decodeBase64Url, encodeBase64Url, hex, MAX_BODY_BYTES, MAX_CLOCK_SKEW_SECONDS, OPERATIONS, parseRequest,
	parseSigned, type Operation,
} from "./protocol.ts";
import { CONTROL_PROTOCOL, DATA_PROTOCOL, refusal, RelayMac, type AllowedMac, type RelayUpgrade } from "./relay.ts";

export { PushRelayMac, RelayMac };

// Every request is checked here before it reaches storage: path, size, Mac key, signature, time and format.
// Requests from keys that the owner has not allowed never reach a Durable Object.
export default {
	async fetch(request, env, ctx): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname.startsWith("/v1/relay/")) return openRelay(url, request, env as unknown as Record<string, unknown>, ctx);
		const op = url.pathname.startsWith("/v1/") ? (url.pathname.slice(4) as Operation) : null;
		if (op === null || !OPERATIONS.includes(op)) return reply({ status: 404, body: { error: "not_found" } });
		if (request.method !== "POST") return reply({ status: 405, body: { error: "method_not_allowed" } });

		const body = await readBody(request);
		if (body === null) return reply({ status: 413, body: { error: "too_large" } });

		const mac = await allowedMac(env as unknown as Record<string, unknown>, request.headers.get("remozio-key"));
		if (mac === null) return log(op, null, reply({ status: 403, body: { error: "mac_not_allowed" } }));
		const message = signedBytes(url.host, url.pathname, body);
		if (!(await verifySignature(mac, request.headers.get("remozio-signature"), message))) {
			return log(op, mac.fingerprint, reply({ status: 401, body: { error: "bad_signature" } }));
		}

		let parsed;
		try {
			parsed = parseRequest(op, body);
		} catch (error) {
			if (error instanceof BadRequest) return log(op, mac.fingerprint, reply({ status: 400, body: { error: "bad_request" } }));
			throw error;
		}
		const now = Date.now();
		if (Math.abs(now / 1000 - parsed.ts) > MAX_CLOCK_SKEW_SECONDS) {
			return log(op, mac.fingerprint, reply({ status: 401, body: { error: "bad_time" } }));
		}

		const relay = ctx.exports.RelayMac.get(ctx.exports.RelayMac.idFromName(mac.fingerprint));
		if (parsed.op === "relay-allow") {
			if (!ctx.access) return log(op, mac.fingerprint, refusal(403, "access_required"));
			return log(op, mac.fingerprint, reply(await relay.allow(named(mac), parsed.id, parsed.phone, parsed.secret_hash)));
		}
		// A revoke succeeds only when both objects forgot the phone. The Mac repeats it otherwise.
		if (parsed.op === "revoke") await relay.revoke(parsed.id, parsed.phone);
		const stub = ctx.exports.PushRelayMac.get(ctx.exports.PushRelayMac.idFromName(mac.fingerprint));
		const result: Reply = await stub.handle(mac.fingerprint, parsed, now);
		if (parsed.op === "info" && result.status === 200) result.body.relay = ctx.access ? "ready" : "needs_access";
		return log(op, mac.fingerprint, reply(result));
	},
} satisfies ExportedHandler<Env>;

const UPGRADES = new Map([["mac", "control"], ["mac-connection", "mac"], ["phone", "phone"]] as const);

// The three WebSocket upgrades of RELAY-PROTOCOL.md. Nothing reaches the relay object before Access, the Mac's key
// and the format are checked. The object itself checks the phone's secret.
async function openRelay(url: URL, request: Request, env: Record<string, unknown>, ctx: ExecutionContext): Promise<Response> {
	const kind = (UPGRADES as Map<string, "control" | "mac" | "phone">).get(url.pathname.slice("/v1/relay/".length));
	if (kind === undefined) return refusal(404, "not_found");
	const op = `relay-${kind}`;
	if (request.method !== "GET" || request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
		return log(op, null, refusal(426, "upgrade_required"));
	}
	if (!ctx.access) return log(op, null, refusal(403, "access_required"));
	if (request.headers.get("sec-websocket-protocol") !== (kind === "control" ? CONTROL_PROTOCOL : DATA_PROTOCOL)) {
		return log(op, null, refusal(400, "bad_request"));
	}

	const mac = kind === "phone" ? await phonesMac(env, request.headers.get("remozio-mac")) : await allowedMac(env, request.headers.get("remozio-key"));
	if (mac === null) return log(op, null, refusal(403, "mac_not_allowed"));
	const upgrade = kind === "phone" ? phoneUpgrade(request) : await macUpgrade(kind, mac, url, request);
	if (upgrade instanceof Response) return log(op, mac.fingerprint, upgrade);

	const relay = ctx.exports.RelayMac.get(ctx.exports.RelayMac.idFromName(mac.fingerprint));
	const headers = { upgrade: "websocket", "remozio-upgrade": JSON.stringify({ mac: named(mac), upgrade }) };
	return log(op, mac.fingerprint, await relay.fetch(new Request(url.origin, { headers })));
}

// The phone names its Mac by the full fingerprint of the Mac's key.
async function phonesMac(env: Record<string, unknown>, header: string | null): Promise<MacKey | null> {
	const raw = header === null ? null : decodeBase64Url(header);
	if (raw?.length !== 32) return null;
	const key = env[secretName(hex(raw))];
	const mac = typeof key === "string" ? await allowedMac(env, key.trim()) : null;
	return mac?.fingerprint === hex(raw) ? mac : null;
}

function phoneUpgrade(request: Request): RelayUpgrade | Response {
	const phone = request.headers.get("remozio-phone"), secret = request.headers.get("remozio-secret");
	if (phone === null || secret === null || decodeBase64Url(phone)?.length !== 32 || decodeBase64Url(secret)?.length !== 32) {
		return refusal(400, "bad_request");
	}
	return { kind: "phone", phone, secret };
}

async function macUpgrade(kind: "control" | "mac", mac: MacKey, url: URL, request: Request): Promise<RelayUpgrade | Response> {
	const body = decodeBase64Url(request.headers.get("remozio-request") ?? "");
	if (body === null) return refusal(400, "bad_request");
	const message = signedBytes(url.host, url.pathname, body);
	if (!(await verifySignature(mac, request.headers.get("remozio-signature"), message))) return refusal(401, "bad_signature");
	try {
		const fields = parseSigned<string>(body, kind === "mac" ? { connection: 16 } : {});
		if (Math.abs(Date.now() / 1000 - fields.ts) > MAX_CLOCK_SKEW_SECONDS) return refusal(401, "bad_time");
		return kind === "mac" ? { kind, connection: fields.connection as string } : { kind, id: fields.id };
	} catch (error) {
		if (error instanceof BadRequest) return refusal(400, "bad_request");
		throw error;
	}
}

function named(mac: MacKey): AllowedMac {
	return { name: secretName(mac.fingerprint), key: encodeBase64Url(mac.raw) };
}

// Reads at most MAX_BODY_BYTES. Returns null for a larger body.
async function readBody(request: Request): Promise<Uint8Array | null> {
	const length = request.headers.get("content-length");
	if (length !== null && Number(length) > MAX_BODY_BYTES) return null;
	if (request.body === null) return new Uint8Array();
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.length;
		if (total > MAX_BODY_BYTES) {
			await reader.cancel();
			return null;
		}
		chunks.push(value);
	}
	const body = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.length;
	}
	return body;
}

function reply(result: Reply): Response {
	const headers: Record<string, string> = { "content-type": "application/json", "cache-control": "no-store" };
	if (result.retryAfter !== undefined) headers["retry-after"] = String(result.retryAfter);
	return new Response(JSON.stringify(result.body), { status: result.status, headers });
}

// Logs only the operation, the status and a short prefix of the Mac key's fingerprint.
// Never a token, a phone handle, a request body or a header.
function log(op: string, fingerprint: string | null, response: Response): Response {
	console.log(JSON.stringify({ op, status: response.status, mac: fingerprint?.slice(0, 8) ?? null }));
	return response;
}
