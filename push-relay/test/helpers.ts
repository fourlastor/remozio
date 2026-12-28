import { env, exports } from "cloudflare:workers";
import { vi } from "vitest";
import worker from "../src/index.ts";
import { decodeBase64Url, encodeBase64Url } from "../src/protocol.ts";

export const HOST = "relay.test";
export const FCM_SEND = "https://fcm.googleapis.com/v1/projects/relay-test/messages:send";
export const OAUTH = "https://oauth2.googleapis.com/token";

export type MacName = "mac" | "second" | "other";

interface Mac {
	privateKey: CryptoKey;
	publicKey: string;
}

const macs = new Map<MacName, Mac>();

async function mac(name: MacName): Promise<Mac> {
	const cached = macs.get(name);
	if (cached) return cached;
	const source = { mac: env.TEST_MAC_PRIVATE_JWK, second: env.TEST_SECOND_PRIVATE_JWK, other: env.TEST_OTHER_PRIVATE_JWK }[name];
	const jwk = JSON.parse(source as string) as JsonWebKey;
	const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
	const publicJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
	const publicKey = await crypto.subtle.importKey("jwk", publicJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
	const raw = new Uint8Array((await crypto.subtle.exportKey("raw", publicKey)) as ArrayBuffer);
	const result = { privateKey, publicKey: encodeBase64Url(raw) };
	macs.set(name, result);
	return result;
}

export function bytes(length: number, fill?: number): string {
	const value = fill === undefined ? crypto.getRandomValues(new Uint8Array(length)) : new Uint8Array(length).fill(fill);
	return encodeBase64Url(value);
}

export interface CallOptions {
	mac?: MacName;
	ts?: number;
	id?: string;
	host?: string;
	path?: string;
	signPath?: string;
	method?: string;
	body?: string;
	signBody?: string;
	signature?: string | null;
	// Whether Cloudflare Access let the request through. The default is true.
	access?: boolean;
}

// Signs and sends one request, as a Mac would.
export async function call(op: string, fields: Record<string, unknown> = {}, options: CallOptions = {}): Promise<Response> {
	const signer = await mac(options.mac ?? "mac");
	const path = options.path ?? `/v1/${op}`;
	const body =
		options.body ??
		JSON.stringify({ ts: options.ts ?? Math.floor(Date.now() / 1000), id: options.id ?? bytes(16), ...fields });
	const signed = new TextEncoder().encode(
		`remozio-push-relay-v1\n${options.host ?? HOST}\n${options.signPath ?? path}\n${options.signBody ?? body}`,
	);
	const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer.privateKey, signed);
	const headers: Record<string, string> = { "remozio-key": signer.publicKey };
	if (options.signature !== null) headers["remozio-signature"] = options.signature ?? encodeBase64Url(new Uint8Array(signature));
	return deliver(
		new Request(`https://${HOST}${path}`, {
			method: options.method ?? "POST",
			headers,
			body: options.method === "GET" ? undefined : body,
		}),
		options.access,
	);
}

// Calls the Worker as Cloudflare does. `ctx.access` exists only for a request that Access let through.
async function deliver(request: Request, access = true): Promise<Response> {
	const ctx = { exports, access: access ? { aud: "test" } : undefined } as unknown as ExecutionContext;
	return worker.fetch(request as Parameters<typeof worker.fetch>[0], env, ctx as Parameters<typeof worker.fetch>[2]);
}

const CONTROL = "remozio.relay-control.v1";
const DATA = "remozio.ciphertext.v1";

export async function macFingerprint(name: MacName = "mac"): Promise<string> {
	return sha256((await mac(name)).publicKey);
}

export async function sha256(value: string): Promise<string> {
	return encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", decodeBase64Url(value)!)));
}

async function upgrade(path: string, protocol: string, headers: Record<string, string>, access?: boolean): Promise<Response> {
	const all = { upgrade: "websocket", "sec-websocket-protocol": protocol, ...headers };
	return deliver(new Request(`https://${HOST}${path}`, { headers: all }), access);
}

export async function macUpgrade(
	path: "mac" | "mac-connection",
	fields: Record<string, unknown> = {},
	options: CallOptions = {},
): Promise<Response> {
	const signer = await mac(options.mac ?? "mac");
	const full = `/v1/relay/${path}`;
	const body = JSON.stringify({ ts: options.ts ?? Math.floor(Date.now() / 1000), id: options.id ?? bytes(16), ...fields });
	const signed = new TextEncoder().encode(`remozio-push-relay-v1\n${HOST}\n${options.signPath ?? full}\n${body}`);
	const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer.privateKey, signed);
	const headers = {
		"remozio-key": signer.publicKey,
		"remozio-request": encodeBase64Url(new TextEncoder().encode(body)),
		"remozio-signature": encodeBase64Url(new Uint8Array(signature)),
	};
	return upgrade(full, path === "mac" ? CONTROL : DATA, headers, options.access);
}

export interface Phone {
	handle: string;
	secret: string;
	mac?: MacName;
}

export async function phoneUpgrade(
	phone: Phone,
	options: { access?: boolean; protocol?: string; fingerprint?: string } = {},
): Promise<Response> {
	const headers = {
		"remozio-mac": options.fingerprint ?? (await macFingerprint(phone.mac)),
		"remozio-phone": phone.handle,
		"remozio-secret": phone.secret,
	};
	return upgrade("/v1/relay/phone", options.protocol ?? DATA, headers, options.access);
}

// The client side of one accepted WebSocket. It keeps everything that arrives, in order.
export class Socket {
	private readonly waiting: ((value: string) => void)[] = [];
	private readonly received: string[] = [];
	readonly closed: Promise<string>;

	constructor(private readonly socket: WebSocket) {
		socket.binaryType = "arraybuffer";
		socket.addEventListener("message", (event) => {
			const value = typeof event.data === "string" ? event.data : encodeBase64Url(new Uint8Array(event.data as ArrayBuffer));
			const next = this.waiting.shift();
			if (next) next(value);
			else this.received.push(value);
		});
		this.closed = new Promise((resolve) => {
			socket.addEventListener("close", (event) => resolve(`${event.code} ${event.reason}`));
		});
		socket.accept();
	}
	send(value: string | Uint8Array) {
		this.socket.send(value);
	}
	// The next text message, or the next binary message as base64url.
	next(): Promise<string> {
		const value = this.received.shift();
		return value === undefined ? new Promise((resolve) => this.waiting.push(resolve)) : Promise.resolve(value);
	}
	close() {
		this.socket.close(1000, "done");
	}
}

export function socket(response: Response): Socket {
	if (response.status !== 101 || !response.webSocket) throw new Error(`No connection: ${response.status}`);
	return new Socket(response.webSocket);
}

export interface SentMessage {
	token: string;
	data: Record<string, string>;
	android: { priority: string; ttl: string; restricted_package_name: string };
}

export interface FakeGoogle {
	sent: SentMessage[];
	oauthCalls: number;
	authorizations: string[];
	assertions: string[];
	// Makes the reply to the next FCM sends. The default is success. Each reply is made inside the request that
	// reads it, because the Workers runtime does not let one request read another request's body.
	replies: (() => Response)[];
}

// Replaces every outbound request. OAuth always succeeds; FCM answers from `replies`, then with success.
export function fakeGoogle(): FakeGoogle {
	const fake: FakeGoogle = { sent: [], oauthCalls: 0, authorizations: [], assertions: [], replies: [] };
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		const request = new Request(input, init);
		if (request.url === OAUTH) {
			fake.oauthCalls++;
			fake.assertions.push(new URLSearchParams(await request.text()).get("assertion") ?? "");
			return Response.json({ access_token: `access-${fake.oauthCalls}`, expires_in: 3600 });
		}
		if (request.url === FCM_SEND) {
			fake.authorizations.push(request.headers.get("authorization") ?? "");
			fake.sent.push(((await request.json()) as { message: SentMessage }).message);
			return fake.replies.shift()?.() ?? Response.json({ name: "projects/relay-test/messages/1" });
		}
		throw new Error(`Unexpected outbound request to ${request.url}`);
	});
	return fake;
}

export function fcmError(status: number, code: string, headers: Record<string, string> = {}): Response {
	return Response.json(
		{
			error: {
				code: status,
				details: [{ "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError", errorCode: code }],
			},
		},
		{ status, headers },
	);
}

// Moves the clock to a fresh hour, so each test starts with empty rate-limit windows.
let clock = Date.UTC(2030, 0, 1);
export function freshClock(): { advance(ms: number): void } {
	clock += 2 * 3_600_000;
	vi.spyOn(Date, "now").mockImplementation(() => clock);
	return {
		advance(ms: number) {
			clock += ms;
		},
	};
}

export function standardBase64(value: string): string {
	return btoa(atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4)));
}
