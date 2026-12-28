import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

// The push relay for Remozio. Each owner deploys their own copy; see README.md.
// Allowed Macs are separate secrets named MAC_KEY_<fingerprint>. They are not declared here, because their names
// are only known when the owner allows a Mac.
export default defineConfig({
	worker: {
		name: "remozio-push-relay",
		compatibilityDate: "2026-11-04",
		entrypoint,
		// Cloudflare Access protects one exact address, so the relay must not have a second one.
		previewUrls: false,
		env: {
			// The Android package that may receive messages. Change it only for a build with another package name.
			ANDROID_PACKAGE: bindings.text("dev.sebastiano.remozio.android"),
			// The Firebase service account JSON. Only the relay reads it.
			FCM_SERVICE_ACCOUNT: bindings.secret(),
			// 32 random bytes, base64. The relay encrypts stored phone tokens with this key.
			TOKEN_KEY: bindings.secret(),
		},
		exports: {
			PushRelayMac: exports.durableObject({ storage: "sqlite" }),
			RelayMac: exports.durableObject({ storage: "sqlite" }),
		},
	},
});
