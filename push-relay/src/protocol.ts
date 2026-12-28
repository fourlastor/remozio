// Request formats of the push relay protocol, version 1. Every byte field has a fixed length, so a Mac cannot
// send free text through the relay.

export const MAX_BODY_BYTES = 2048;
export const MAX_TOKEN_BYTES = 1024;
export const MAX_CLOCK_SKEW_SECONDS = 120;
export const MAX_WAKE_TTL_SECONDS = 300;

export type Operation = "info" | "register" | "challenge" | "wake" | "revoke" | "relay-allow";
export const OPERATIONS: readonly Operation[] = ["info", "register", "challenge", "wake", "revoke", "relay-allow"];

interface Common {
	ts: number;
	id: string;
}

export type RelayRequest =
	| (Common & { op: "info" })
	| (Common & { op: "register"; phone: string; token: string })
	| (Common & { op: "challenge"; phone: string; candidate: string; challenge: string; enrollment: string })
	| (Common & { op: "wake"; phone: string; wake: string; enrollment: string; ttl: number })
	| (Common & { op: "revoke"; phone: string })
	| (Common & { op: "relay-allow"; phone: string; secret_hash: string });

// What the push object handles.
export type PushRequest = Exclude<RelayRequest, { op: "relay-allow" }>;

// The fields of each operation, besides `ts` and `id`, with their decoded byte length.
// A length of 0 marks a field with its own rules.
const FIELDS: Record<Operation, Record<string, number>> = {
	info: {},
	register: { phone: 32, token: 0 },
	challenge: { phone: 32, candidate: 16, challenge: 32, enrollment: 32 },
	wake: { phone: 32, wake: 32, enrollment: 32, ttl: 0 },
	revoke: { phone: 32 },
	"relay-allow": { phone: 32, secret_hash: 32 },
};

export class BadRequest extends Error {}

export function parseRequest(op: Operation, body: Uint8Array): RelayRequest {
	const fields = parseSigned(body, FIELDS[op]);
	if (op === "register") requireToken(fields.token);
	if (op === "wake") {
		const ttl = fields.ttl;
		if (!Number.isSafeInteger(ttl) || (ttl as number) < 1 || (ttl as number) > MAX_WAKE_TTL_SECONDS) {
			throw new BadRequest("bad ttl");
		}
	}
	return { ...fields, op } as RelayRequest;
}

// Checks the JSON that a Mac signs: exactly `ts`, `id` and the given fields.
export function parseSigned<Name extends string>(body: Uint8Array, lengths: Record<Name, number>): Common & Record<Name, unknown> {
	let value: unknown;
	try {
		value = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(body));
	} catch {
		throw new BadRequest("body is not JSON");
	}
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new BadRequest("body is not an object");
	}
	const fields = value as Record<string, unknown>;
	const expected = ["ts", "id", ...Object.keys(lengths)];
	const keys = Object.keys(fields);
	if (keys.length !== expected.length || !expected.every((key) => key in fields)) {
		throw new BadRequest("unexpected fields");
	}
	if (!Number.isSafeInteger(fields.ts) || (fields.ts as number) < 0) throw new BadRequest("bad ts");
	requireBytes(fields.id, 16, "id");
	for (const [name, length] of Object.entries<number>(lengths)) {
		if (length > 0) requireBytes(fields[name], length, name);
	}
	return fields as unknown as Common & Record<Name, unknown>;
}

function requireBytes(value: unknown, length: number, name: string): void {
	if (typeof value !== "string" || decodeBase64Url(value)?.length !== length) {
		throw new BadRequest(`bad ${name}`);
	}
}

// FCM registration tokens are printable ASCII without spaces.
function requireToken(value: unknown): void {
	if (typeof value !== "string" || value.length === 0 || value.length > MAX_TOKEN_BYTES) {
		throw new BadRequest("bad token");
	}
	for (let i = 0; i < value.length; i++) {
		const code = value.charCodeAt(i);
		if (code < 33 || code > 126) throw new BadRequest("bad token");
	}
}

const BASE64URL = /^[A-Za-z0-9_-]*$/;

// Decodes unpadded base64url. Returns null for any other spelling, so each value has exactly one encoding.
export function decodeBase64Url(text: string): Uint8Array | null {
	if (!BASE64URL.test(text) || text.length % 4 === 1) return null;
	const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
	let binary: string;
	try {
		binary = atob(padded);
	} catch {
		return null;
	}
	const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
	return encodeBase64Url(bytes) === text ? bytes : null;
}

export function encodeBase64Url(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeBase64(text: string): Uint8Array | null {
	try {
		return Uint8Array.from(atob(text.trim()), (c) => c.charCodeAt(0));
	} catch {
		return null;
	}
}

export function encodeBase64(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary);
}

export function hex(bytes: ArrayBuffer | Uint8Array): string {
	return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}
