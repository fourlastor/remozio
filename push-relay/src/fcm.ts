import { decodeBase64, encodeBase64Url } from "./protocol.ts";

// Sends FCM HTTP v1 data messages with the owner's service account. Nothing here is logged.

const SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token";
const FCM_API = "https://fcm.googleapis.com/v1/projects";
// Google's access tokens last one hour. The relay renews one when less than five minutes remain.
const RENEW_BEFORE_MS = 5 * 60 * 1000;

export interface ServiceAccount {
	projectId: string;
	clientEmail: string;
	privateKey: string;
	tokenUri: string;
}

export class ConfigurationError extends Error {}

export function parseServiceAccount(json: unknown): ServiceAccount {
	let value: unknown;
	try {
		value = typeof json === "string" ? JSON.parse(json) : null;
	} catch {
		value = null;
	}
	const fields = value as Record<string, unknown> | null;
	if (
		!fields ||
		fields.type !== "service_account" ||
		typeof fields.project_id !== "string" ||
		!/^[a-z0-9-]{1,128}$/.test(fields.project_id) ||
		typeof fields.client_email !== "string" ||
		typeof fields.private_key !== "string" ||
		(fields.token_uri !== undefined && fields.token_uri !== DEFAULT_TOKEN_URI)
	) {
		throw new ConfigurationError("FCM_SERVICE_ACCOUNT is not a Firebase service account JSON");
	}
	return {
		projectId: fields.project_id,
		clientEmail: fields.client_email,
		privateKey: fields.private_key,
		tokenUri: DEFAULT_TOKEN_URI,
	};
}

export type SendResult =
	| { kind: "sent" }
	| { kind: "unregistered" }
	| { kind: "wrong_project" }
	| { kind: "failed"; retryAfterSeconds?: number };

export interface Message {
	token: string;
	data: Record<string, string>;
	priority: "HIGH" | "NORMAL";
	ttlSeconds: number;
	packageName: string;
}

interface CachedAccessToken {
	clientEmail: string;
	value: string;
	expiresAt: number;
}

// One access token per isolate. A new service account replaces it.
let cached: CachedAccessToken | null = null;

export function clearAccessTokenCache(): void {
	cached = null;
}

export async function send(account: ServiceAccount, message: Message): Promise<SendResult> {
	let accessToken: string;
	try {
		accessToken = await getAccessToken(account);
	} catch {
		return { kind: "failed" };
	}
	let response: Response;
	try {
		response = await fetch(`${FCM_API}/${account.projectId}/messages:send`, {
			method: "POST",
			headers: { authorization: `Bearer ${accessToken}`, "content-type": "application/json" },
			body: JSON.stringify({
				message: {
					token: message.token,
					data: message.data,
					android: {
						priority: message.priority,
						ttl: `${message.ttlSeconds}s`,
						restricted_package_name: message.packageName,
					},
				},
			}),
		});
	} catch {
		return { kind: "failed" };
	}
	if (response.ok) return { kind: "sent" };
	const codes = await errorCodes(response);
	if (response.status === 404 && codes.includes("UNREGISTERED")) return { kind: "unregistered" };
	if (response.status === 403 && codes.includes("SENDER_ID_MISMATCH")) return { kind: "wrong_project" };
	if (response.status === 401) cached = null;
	return { kind: "failed", retryAfterSeconds: retryAfter(response.headers.get("retry-after")) };
}

async function errorCodes(response: Response): Promise<string[]> {
	try {
		const body = (await response.json()) as { error?: { details?: { "@type"?: string; errorCode?: string }[] } };
		return (body.error?.details ?? [])
			.filter((d) => d["@type"] === "type.googleapis.com/google.firebase.fcm.v1.FcmError")
			.map((d) => d.errorCode ?? "");
	} catch {
		return [];
	}
}

function retryAfter(header: string | null): number | undefined {
	if (header === null || !/^\d{1,6}$/.test(header.trim())) return undefined;
	return Math.min(Number(header.trim()), 3600);
}

async function getAccessToken(account: ServiceAccount): Promise<string> {
	const now = Date.now();
	if (cached && cached.clientEmail === account.clientEmail && cached.expiresAt - RENEW_BEFORE_MS > now) {
		return cached.value;
	}
	const assertion = await signJwt(account, Math.floor(now / 1000));
	const response = await fetch(account.tokenUri, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }),
	});
	if (!response.ok) throw new Error("OAuth token request failed");
	const body = (await response.json()) as { access_token?: unknown; expires_in?: unknown };
	if (typeof body.access_token !== "string" || typeof body.expires_in !== "number") {
		throw new Error("OAuth token response is invalid");
	}
	cached = { clientEmail: account.clientEmail, value: body.access_token, expiresAt: now + body.expires_in * 1000 };
	return body.access_token;
}

async function signJwt(account: ServiceAccount, issuedAt: number): Promise<string> {
	const encode = (value: object) => encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)));
	const header = encode({ alg: "RS256", typ: "JWT" });
	const claims = encode({
		iss: account.clientEmail,
		scope: SCOPE,
		aud: account.tokenUri,
		iat: issuedAt,
		exp: issuedAt + 3600,
	});
	const key = await importPrivateKey(account.privateKey);
	const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${header}.${claims}`));
	return `${header}.${claims}.${encodeBase64Url(new Uint8Array(signature))}`;
}

async function importPrivateKey(pem: string): Promise<CryptoKey> {
	const body = pem
		.replace(/-----BEGIN PRIVATE KEY-----/, "")
		.replace(/-----END PRIVATE KEY-----/, "")
		.replace(/\s+/g, "");
	const der = decodeBase64(body);
	if (der === null) throw new ConfigurationError("The service account private key is not PEM");
	return crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
}
