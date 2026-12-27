// Writes the relay's first secrets to a private file for `cf deploy --secrets-file`.
// Usage: node scripts/secrets-file.mjs <service-account.json> <output.json>
// It reads the Firebase service account and makes a new random TOKEN_KEY. Delete the output file after deploying.
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [input, output] = process.argv.slice(2);
if (!input || !output) {
	console.error("Usage: node scripts/secrets-file.mjs <service-account.json> <output.json>");
	process.exit(1);
}
const account = JSON.parse(readFileSync(input, "utf8"));
if (account.type !== "service_account" || typeof account.project_id !== "string" || typeof account.private_key !== "string") {
	console.error("The input file is not a Firebase service account JSON.");
	process.exit(1);
}
const secrets = { FCM_SERVICE_ACCOUNT: JSON.stringify(account), TOKEN_KEY: randomBytes(32).toString("base64") };
writeFileSync(output, JSON.stringify(secrets), { mode: 0o600, flag: "wx" });
console.log(`Wrote ${output} for Firebase project ${account.project_id}.`);
