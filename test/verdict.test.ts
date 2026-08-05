// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeReferenceId, sanitizeReferenceId, sanitizeVerdict } from "../src/verdict.ts";

test("sanitizeVerdict on allow drops any deny-only fields", () => {
  const out = sanitizeVerdict({ action: "allow", deny_reason: "x", reference_id: "y" });
  assert.deepEqual(out, { action: "allow" });
});

test("sanitizeVerdict truncates deny_reason to 500 characters", () => {
  const long = "a".repeat(600);
  const out = sanitizeVerdict({ action: "deny", deny_reason: long });
  assert.equal(out.action, "deny");
  assert.equal(out.deny_reason?.length, 500);
});

test("sanitizeVerdict keeps a short deny_reason unchanged", () => {
  const out = sanitizeVerdict({ action: "deny", deny_reason: "no cards" });
  assert.equal(out.deny_reason, "no cards");
});

test("sanitizeVerdict strips disallowed chars from reference_id and caps at 50", () => {
  const out = sanitizeVerdict({ action: "deny", reference_id: "scan#01 (secret)!!" });
  assert.equal(out.reference_id, "scan01secret");
  const long = sanitizeVerdict({ action: "deny", reference_id: "x".repeat(80) });
  assert.equal(long.reference_id?.length, 50);
});

test("sanitizeVerdict omits a reference_id that sanitizes to empty", () => {
  const out = sanitizeVerdict({ action: "deny", deny_reason: "r", reference_id: "###" });
  assert.equal(out.reference_id, undefined);
  assert.ok(!("reference_id" in out));
});

test("sanitizeReferenceId returns undefined for empty/invalid input", () => {
  assert.equal(sanitizeReferenceId(undefined), undefined);
  assert.equal(sanitizeReferenceId(""), undefined);
  assert.equal(sanitizeReferenceId("＊＊＊"), undefined);
});

test("makeReferenceId produces a prefixed, allowed-char token within limits", () => {
  const id = makeReferenceId("pci");
  assert.match(id, /^pci_[A-Za-z0-9]+$/);
  assert.ok(id.length <= 50);

  const noPrefix = makeReferenceId(undefined);
  assert.match(noPrefix, /^[A-Za-z0-9]+$/);
  assert.ok(noPrefix.length > 0);
});

test("makeReferenceId is unique across calls", () => {
  const ids = new Set(Array.from({ length: 50 }, () => makeReferenceId("x")));
  assert.equal(ids.size, 50);
});
