// Bindings that only the tests use. vitest.config.ts creates them for each run.
declare namespace Cloudflare {
	interface Env {
		TEST_MAC_PRIVATE_JWK: string;
		TEST_SECOND_PRIVATE_JWK: string;
		TEST_OTHER_PRIVATE_JWK: string;
	}
}
