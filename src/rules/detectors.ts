// SPDX-License-Identifier: Apache-2.0
/**
 * Built-in content detectors. Each takes a haystack string and returns the
 * first matched substring (for redacted evidence logging) or null.
 *
 * These favor precision over recall — e.g. credit-card matches are Luhn-checked
 * — because a false positive blocks a real user request. They are examples, not
 * a complete DLP suite; extend as your policy requires.
 */

import type { BuiltinDetector } from "../types.ts";

export type Detector = (haystack: string) => string | null;

/** Luhn checksum used to validate candidate payment-card numbers. */
function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48; // '0' === 48
    if (d < 0 || d > 9) return false;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** 13–19 digit runs allowing spaces/dashes as separators, then Luhn-checked. */
const creditCard: Detector = (haystack) => {
  const re = /\b(?:\d[ -]?){12,18}\d\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(haystack)) !== null) {
    const raw = m[0];
    const digits = raw.replace(/[ -]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
      return raw;
    }
  }
  return null;
};

/**
 * US SSN: AAA-GG-SSSS with separators, excluding blocks the SSA never issues
 * (area 000/666/900-999, group 00, serial 0000). Requires a delimiter to keep
 * the false-positive rate down versus a bare 9-digit run.
 */
const usSsn: Detector = (haystack) => {
  const re = /\b(\d{3})([ -])(\d{2})\2(\d{4})\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(haystack)) !== null) {
    const area = m[1]!;
    const group = m[3]!;
    const serial = m[4]!;
    if (area === "000" || area === "666" || Number(area) >= 900) continue;
    if (group === "00") continue;
    if (serial === "0000") continue;
    return m[0];
  }
  return null;
};

/** AWS access key id: AKIA/ASIA/AGPA/AIDA… + 16 base32-ish chars. */
const awsAccessKey: Detector = (haystack) => {
  const m = /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b/.exec(haystack);
  return m ? m[0] : null;
};

/** PEM private-key header for RSA/EC/OpenSSH/PGP/generic private keys. */
const privateKeyBlock: Detector = (haystack) => {
  const m = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/.exec(haystack);
  return m ? m[0] : null;
};

/**
 * Generic long secret assigned to a key-ish name, e.g.
 *   api_key = "sk-abc...", AUTH_TOKEN: 9f8c...  (>= 16 secret chars).
 * Deliberately conservative to avoid flagging ordinary prose.
 */
const genericApiKey: Detector = (haystack) => {
  // No leading \b so underscore-joined names (AUTH_TOKEN) still match; the
  // required assignment separator plus a >=16-char value keep prose out.
  const re =
    /(?:api[_-]?key|secret|token|password|passwd|access[_-]?key|client[_-]?secret|bearer)\s*[:=]\s*['"]?([A-Za-z0-9_\-./+=]{16,})['"]?/i;
  const m = re.exec(haystack);
  return m ? m[0] : null;
};

const emailAddress: Detector = (haystack) => {
  const m = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.exec(haystack);
  return m ? m[0] : null;
};

const ipv4: Detector = (haystack) => {
  const re = /\b((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
  const m = re.exec(haystack);
  return m ? m[0] : null;
};

export const DETECTORS: Record<BuiltinDetector, Detector> = {
  credit_card: creditCard,
  us_ssn: usSsn,
  aws_access_key: awsAccessKey,
  private_key_block: privateKeyBlock,
  generic_api_key: genericApiKey,
  email_address: emailAddress,
  ipv4,
};
