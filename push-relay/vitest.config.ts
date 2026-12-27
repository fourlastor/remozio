import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// Test keys are made fresh for each run, so no key is ever committed. Nothing here reaches Cloudflare or Google:
// the tests replace every outbound request with a fake.
const mac = generateKeyPairSync("ec", { namedCurve: "P-256" });
function allowed(key: ReturnType<typeof generateKeyPairSync>) {
	const jwk = key.publicKey.export({ format: "jwk" });
	const raw = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
	const name = `MAC_KEY_${createHash("sha256").update(raw).digest("hex").slice(0, 16)}`;
	return { [name]: raw.toString("base64url") };
}
const second = generateKeyPairSync("ec", { namedCurve: "P-256" });
const google = generateKeyPairSync("rsa", { modulusLength: 2048 });

export default defineConfig({
	plugins: [
		cloudflareTest({
			remoteBindings: false,
			config: "./cloudflare.config.ts",
			miniflare: {
				bindings: {
					FCM_SERVICE_ACCOUNT: JSON.stringify({
						type: "service_account",
						project_id: "relay-test",
						client_email: "relay@relay-test.iam.gserviceaccount.com",
						private_key: google.privateKey.export({ format: "pem", type: "pkcs8" }),
						token_uri: "https://oauth2.googleapis.com/token",
					}),
					TOKEN_KEY: randomBytes(32).toString("base64"),
					...allowed(mac),
					...allowed(second),
					// Read only by the tests: the private keys of two allowed Macs, and of one that is not allowed.
					TEST_MAC_PRIVATE_JWK: JSON.stringify(mac.privateKey.export({ format: "jwk" })),
					TEST_SECOND_PRIVATE_JWK: JSON.stringify(second.privateKey.export({ format: "jwk" })),
					TEST_OTHER_PRIVATE_JWK: JSON.stringify(
						generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" }),
					),
				},
			},
		}),
	],
	test: {
		// The relay logs one line per request. Show it only for failed tests.
		silent: "passed-only",
	},
});
