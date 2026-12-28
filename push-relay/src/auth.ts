import { decodeBase64Url, hex } from "./protocol.ts";

// The Mac signs this prefix, the relay host, the request path and the exact body bytes.
export const SIGNATURE_CONTEXT = "remozio-push-relay-v1";

export interface MacKey {
	// The SHA-256 of the raw public key, as lowercase hex. It names the Mac's storage and its secret.
	fingerprint: string;
	key: CryptoKey;
	raw: Uint8Array;
}

// The secret that allows a Mac: MAC_KEY_ followed by the first 16 hex digits of its fingerprint.
// Its value is the Mac's public key, exactly as the Mac sends it in the Remozio-Key header.
export function secretName(fingerprint: string): string {
	return `MAC_KEY_${fingerprint.slice(0, 16)}`;
}

// Returns the Mac's key when the header names an allowed key, or null.
export async function allowedMac(env: Record<string, unknown>, header: string | null): Promise<MacKey | null> {
	if (header === null) return null;
	const raw = decodeBase64Url(header);
	// An uncompressed P-256 point: 0x04, then 32 bytes of x and 32 bytes of y.
	if (raw === null || raw.length !== 65 || raw[0] !== 4) return null;
	const fingerprint = hex(await crypto.subtle.digest("SHA-256", raw));
	const allowed = env[secretName(fingerprint)];
	if (typeof allowed !== "string" || allowed.trim() !== header) return null;
	try {
		const key = await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
		return { fingerprint, key, raw };
	} catch {
		return null;
	}
}

export function signedBytes(host: string, path: string, body: Uint8Array): Uint8Array {
	const prefix = new TextEncoder().encode(`${SIGNATURE_CONTEXT}\n${host}\n${path}\n`);
	const message = new Uint8Array(prefix.length + body.length);
	message.set(prefix);
	message.set(body, prefix.length);
	return message;
}

// The signature is the 64-byte r||s form (CryptoKit's rawRepresentation), base64url without padding.
export async function verifySignature(mac: MacKey, header: string | null, message: Uint8Array): Promise<boolean> {
	if (header === null) return false;
	const signature = decodeBase64Url(header);
	if (signature === null || signature.length !== 64) return false;
	return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, mac.key, signature, message);
}
