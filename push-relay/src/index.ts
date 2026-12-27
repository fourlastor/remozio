import { allowedMac, signedBytes, verifySignature } from "./auth.ts";
import { PushRelayMac, type Reply } from "./mac.ts";
import { BadRequest, MAX_BODY_BYTES, MAX_CLOCK_SKEW_SECONDS, OPERATIONS, parseRequest, type Operation } from "./protocol.ts";

export { PushRelayMac };

// Every request is checked here before it reaches storage: path, size, Mac key, signature, time and format.
// Requests from keys that the owner has not allowed never reach a Durable Object.
export default {
	async fetch(request, env, ctx): Promise<Response> {
		const url = new URL(request.url);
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

		const stub = ctx.exports.PushRelayMac.get(ctx.exports.PushRelayMac.idFromName(mac.fingerprint));
		const result = await stub.handle(mac.fingerprint, parsed, now);
		return log(op, mac.fingerprint, reply(result));
	},
} satisfies ExportedHandler<Env>;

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
function log(op: Operation, fingerprint: string | null, response: Response): Response {
	console.log(JSON.stringify({ op, status: response.status, mac: fingerprint?.slice(0, 8) ?? null }));
	return response;
}
