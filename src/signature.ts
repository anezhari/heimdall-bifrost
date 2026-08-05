// SPDX-License-Identifier: Apache-2.0
/**
 * Standard Webhooks signature verification for Inference hooks.
 * https://www.standardwebhooks.com/
 *
 * Adapted from Anthropic's reference implementation, extended to:
 *   - accept multiple secrets (for zero-downtime secret rotation), and
 *   - report a structured reason so the caller can distinguish a genuinely
 *     UNSIGNED request (relevant to the bootstrap window) from an INVALID one.
 *
 * Two details cause most verification bugs, both handled here:
 *   - the HMAC is computed over the RAW body bytes, before any JSON parsing;
 *   - the secret is decoded with the STANDARD base64 alphabet (+ and /).
 */

import { createHmac, timingSafeEqual } from "node:crypto";

export type SignatureReason =
  "ok" | "unsigned" | "bad_timestamp" | "no_secret_configured" | "no_match";

export interface SignatureResult {
  ok: boolean;
  reason: SignatureReason;
}

type HeaderBag = Record<string, string | string[] | undefined>;

function header(headers: HeaderBag, name: string): string | undefined {
  // Anthropic sends lowercase names; proxies may re-case them.
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === name) {
      const value = headers[key];
      return Array.isArray(value) ? value[0] : value;
    }
  }
  return undefined;
}

/** Decode a `whsec_`-prefixed secret to raw key bytes, or null if malformed. */
function decodeSecret(secret: string): Buffer | null {
  const encoded = secret.startsWith("whsec_") ? secret.slice("whsec_".length) : secret;
  try {
    const key = Buffer.from(encoded, "base64");
    return key.length > 0 ? key : null;
  } catch {
    return null;
  }
}

function equalsConstantTime(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/**
 * Verify a Standard Webhooks signature against any of the provided secrets.
 *
 * @param secrets            One or more `whsec_...` secrets (current, previous).
 * @param headers            Inbound request headers.
 * @param body               Raw request body bytes, exactly as received.
 * @param toleranceSeconds   Max allowed clock skew for `webhook-timestamp`.
 * @param nowSeconds         Injectable clock (unix seconds) for testing.
 */
export function verifySignature(
  secrets: readonly string[],
  headers: HeaderBag,
  body: Buffer,
  toleranceSeconds = 300,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): SignatureResult {
  const messageId = header(headers, "webhook-id");
  const timestamp = header(headers, "webhook-timestamp");
  const signatures = header(headers, "webhook-signature");

  if (!messageId || !timestamp || !signatures) {
    return { ok: false, reason: "unsigned" };
  }

  const signedAt = Number(timestamp);
  if (!Number.isFinite(signedAt) || Math.abs(nowSeconds - signedAt) > toleranceSeconds) {
    return { ok: false, reason: "bad_timestamp" };
  }

  const keys = secrets.map(decodeSecret).filter((k): k is Buffer => k !== null);
  if (keys.length === 0) {
    return { ok: false, reason: "no_secret_configured" };
  }

  const prefix = Buffer.from(`${messageId}.${timestamp}.`);
  const candidates = signatures.split(" ").filter((s) => s.length > 0);

  for (const key of keys) {
    const hmac = createHmac("sha256", key);
    hmac.update(prefix);
    hmac.update(body);
    const expected = "v1," + hmac.digest("base64");
    for (const candidate of candidates) {
      if (equalsConstantTime(candidate, expected)) {
        return { ok: true, reason: "ok" };
      }
    }
  }

  return { ok: false, reason: "no_match" };
}

/**
 * Sign a body the way Anthropic would — used by tests and the dev CLI, never
 * on the request path. Returns the three `webhook-*` header values.
 */
export function signBody(
  secret: string,
  messageId: string,
  timestampSeconds: number,
  body: Buffer,
): { "webhook-id": string; "webhook-timestamp": string; "webhook-signature": string } {
  const key = decodeSecret(secret);
  if (key === null) throw new Error("invalid signing secret");
  const timestamp = String(timestampSeconds);
  const hmac = createHmac("sha256", key);
  hmac.update(Buffer.from(`${messageId}.${timestamp}.`));
  hmac.update(body);
  return {
    "webhook-id": messageId,
    "webhook-timestamp": timestamp,
    "webhook-signature": "v1," + hmac.digest("base64"),
  };
}
