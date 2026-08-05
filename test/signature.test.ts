// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { signBody, verifySignature } from "../src/signature.ts";

const secret = "whsec_" + randomBytes(24).toString("base64");
const now = 1_700_000_000;

function headersFor(body: Buffer, s = secret, ts = now, id = "req_1") {
  return signBody(s, id, ts, body);
}

test("accepts a correctly signed request", () => {
  const body = Buffer.from(JSON.stringify({ type: "prompt" }));
  const headers = headersFor(body);
  const res = verifySignature([secret], headers, body, 300, now);
  assert.equal(res.ok, true);
  assert.equal(res.reason, "ok");
});

test("reports unsigned when signature headers are absent", () => {
  const body = Buffer.from("{}");
  const res = verifySignature([secret], {}, body, 300, now);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "unsigned");
});

test("rejects a tampered body", () => {
  const body = Buffer.from(JSON.stringify({ type: "prompt", x: 1 }));
  const headers = headersFor(body);
  const tampered = Buffer.from(JSON.stringify({ type: "prompt", x: 2 }));
  const res = verifySignature([secret], headers, tampered, 300, now);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "no_match");
});

test("rejects an out-of-tolerance timestamp", () => {
  const body = Buffer.from("{}");
  const headers = headersFor(body, secret, now - 10_000);
  const res = verifySignature([secret], headers, body, 300, now);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "bad_timestamp");
});

test("accepts a signature from the previous secret during rotation", () => {
  const previous = "whsec_" + randomBytes(24).toString("base64");
  const body = Buffer.from(JSON.stringify({ type: "prompt" }));
  const headers = headersFor(body, previous);
  const res = verifySignature([secret, previous], headers, body, 300, now);
  assert.equal(res.ok, true);
});

test("looks up headers case-insensitively", () => {
  const body = Buffer.from("{}");
  const signed = headersFor(body);
  const recased = {
    "Webhook-Id": signed["webhook-id"],
    "Webhook-Timestamp": signed["webhook-timestamp"],
    "Webhook-Signature": signed["webhook-signature"],
  };
  const res = verifySignature([secret], recased, body, 300, now);
  assert.equal(res.ok, true);
});

test("reports no_secret_configured when signed but no secret is known", () => {
  const body = Buffer.from("{}");
  const headers = headersFor(body);
  const res = verifySignature([], headers, body, 300, now);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "no_secret_configured");
});
