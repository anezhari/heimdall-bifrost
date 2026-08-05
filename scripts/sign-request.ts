// SPDX-License-Identifier: Apache-2.0
/**
 * Dev tool: sign a prompt frame the way Anthropic would and POST it to a
 * running Heimdall Bifrost, then print the verdict. Never used on the request
 * path — this is the "client" side, for local testing.
 *
 * Usage:
 *   HEIMDALL_SIGNING_SECRET=whsec_... node scripts/sign-request.ts \
 *     [--file examples/sample-frame.json] [--url http://localhost:8000] [--unsigned]
 *
 * With --unsigned, no signature headers are sent (exercises the bootstrap path).
 */

import { readFileSync } from "node:fs";
import { request } from "node:http";
import { randomUUID } from "node:crypto";
import { URL } from "node:url";
import { signBody } from "../src/signature.ts";

function arg(name: string, fallback?: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  if (i !== -1 && i + 1 < process.argv.length) return process.argv[i + 1];
  return fallback;
}

const file = arg("file", "examples/sample-frame.json")!;
const target = new URL(arg("url", "http://localhost:8000")!);
const unsigned = process.argv.includes("--unsigned");
const secret = arg("secret", process.env.HEIMDALL_SIGNING_SECRET ?? "");

const body = Buffer.from(readFileSync(file, "utf8"));
const messageId = randomUUID();
const timestamp = Math.floor(Date.now() / 1000);

const headers: Record<string, string> = {
  "Content-Type": "application/json",
  "User-Agent": "anthropic-dlp/1",
  "Content-Length": String(body.length),
};

if (!unsigned) {
  if (!secret) {
    console.error(
      "No signing secret. Set HEIMDALL_SIGNING_SECRET or pass --secret, or use --unsigned.",
    );
    process.exit(2);
  }
  Object.assign(headers, signBody(secret, messageId, timestamp, body));
}

const req = request(
  {
    hostname: target.hostname,
    port: target.port || 80,
    path: target.pathname + target.search,
    method: "POST",
    headers,
  },
  (res) => {
    const chunks: Buffer[] = [];
    res.on("data", (c: Buffer) => chunks.push(c));
    res.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      console.log(`HTTP ${res.statusCode}`);
      try {
        console.log(JSON.stringify(JSON.parse(text), null, 2));
      } catch {
        console.log(text);
      }
      process.exit(res.statusCode === 200 ? 0 : 1);
    });
  },
);

req.on("error", (e) => {
  console.error(`request failed: ${e.message}`);
  process.exit(2);
});
req.write(body);
req.end();
