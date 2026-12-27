import { describe, expect, it } from "vitest";
import { ConfigurationError, parseServiceAccount } from "../src/fcm.ts";
import { decodeBase64Url, encodeBase64Url } from "../src/protocol.ts";

describe("base64url", () => {
	it("accepts only the one unpadded spelling of each value", () => {
		const bytes = new Uint8Array([251, 255, 0, 1]);
		const text = encodeBase64Url(bytes);
		expect(text).toBe("-_8AAQ");
		expect(decodeBase64Url(text)).toEqual(bytes);
		expect(decodeBase64Url("-_8AAQ==")).toBeNull();
		expect(decodeBase64Url("+/8AAQ")).toBeNull();
		// The last character carries unused bits that must be zero.
		expect(decodeBase64Url("-_8AAR")).toBeNull();
		expect(decodeBase64Url("A")).toBeNull();
	});
});

describe("service account", () => {
	const valid = {
		type: "service_account",
		project_id: "my-project-1",
		client_email: "relay@my-project-1.iam.gserviceaccount.com",
		private_key: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
	};

	it("reads the fields the relay needs", () => {
		expect(parseServiceAccount(JSON.stringify(valid))).toEqual({
			projectId: "my-project-1",
			clientEmail: valid.client_email,
			privateKey: valid.private_key,
			tokenUri: "https://oauth2.googleapis.com/token",
		});
	});

	it.each([
		["not JSON", "{"],
		["a Firebase client file", JSON.stringify({ project_info: { project_id: "p" }, client: [] })],
		["another key type", JSON.stringify({ ...valid, type: "authorized_user" })],
		["a project ID that is not a path segment", JSON.stringify({ ...valid, project_id: "../other" })],
		["another token endpoint", JSON.stringify({ ...valid, token_uri: "https://example.com/token" })],
	])("refuses %s", (_name, text) => {
		expect(() => parseServiceAccount(text)).toThrow(ConfigurationError);
	});
});
