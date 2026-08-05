// SPDX-License-Identifier: Apache-2.0
/**
 * Build and sanitize the outbound verdict so it always satisfies the wire
 * contract, no matter what a rule author put in the ruleset:
 *   - deny_reason is truncated to 500 characters;
 *   - reference_id is limited to [A-Za-z0-9._:/-] and 50 characters, and a
 *     value that sanitizes to empty is dropped (Anthropic drops it anyway).
 */

import { randomBytes } from "node:crypto";
import type { Verdict } from "./types.ts";

const MAX_DENY_REASON = 500;
const MAX_REFERENCE_ID = 50;
const REFERENCE_ID_ALLOWED = /[^A-Za-z0-9._:/-]/g;

/** A short, url-safe-ish opaque token for a reference id. */
function token(bytes = 6): string {
  return randomBytes(bytes)
    .toString("base64url")
    .replace(/[^A-Za-z0-9]/g, "");
}

/**
 * Compose an opaque reference_id from an optional prefix plus a random token.
 * Contains no request content or personal data, per the endpoint guidance.
 */
export function makeReferenceId(prefix: string | undefined): string {
  const base = prefix && prefix.length > 0 ? `${prefix}_${token()}` : token(8);
  return sanitizeReferenceId(base) ?? token(8);
}

export function sanitizeReferenceId(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const cleaned = value.replace(REFERENCE_ID_ALLOWED, "").slice(0, MAX_REFERENCE_ID);
  return cleaned.length > 0 ? cleaned : undefined;
}

function truncate(reason: string): string {
  return reason.length > MAX_DENY_REASON ? reason.slice(0, MAX_DENY_REASON) : reason;
}

/** Normalize a verdict to the exact shape/limits Anthropic expects. */
export function sanitizeVerdict(verdict: Verdict): Verdict {
  if (verdict.action === "allow") {
    return { action: "allow" };
  }
  const out: Verdict = { action: "deny" };
  if (verdict.deny_reason) out.deny_reason = truncate(verdict.deny_reason);
  const ref = sanitizeReferenceId(verdict.reference_id);
  if (ref) out.reference_id = ref;
  return out;
}

export const ALLOW: Verdict = { action: "allow" };
