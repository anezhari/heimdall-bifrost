// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { createVerdictStore } from "../src/store.ts";
import type { Verdict } from "../src/types.ts";

const allow: Verdict = { action: "allow" };
const deny: Verdict = { action: "deny", deny_reason: "no" };

test("get returns undefined for an unknown id", () => {
  const store = createVerdictStore();
  assert.equal(store.get("missing"), undefined);
});

test("set then get returns the stored verdict", () => {
  const store = createVerdictStore();
  store.set("req_1", deny);
  assert.deepEqual(store.get("req_1"), deny);
  assert.equal(store.size(), 1);
});

test("re-setting the same id overwrites and does not grow", () => {
  const store = createVerdictStore();
  store.set("req_1", allow);
  store.set("req_1", deny);
  assert.deepEqual(store.get("req_1"), deny);
  assert.equal(store.size(), 1);
});

test("evicts the oldest entry beyond maxEntries", () => {
  const store = createVerdictStore(2);
  store.set("a", allow);
  store.set("b", allow);
  store.set("c", allow); // evicts "a"
  assert.equal(store.size(), 2);
  assert.equal(store.get("a"), undefined);
  assert.deepEqual(store.get("b"), allow);
  assert.deepEqual(store.get("c"), allow);
});

test("re-setting a key refreshes its recency so it survives eviction", () => {
  const store = createVerdictStore(2);
  store.set("a", allow);
  store.set("b", allow);
  store.set("a", deny); // "a" becomes newest; "b" is now oldest
  store.set("c", allow); // evicts "b"
  assert.equal(store.get("b"), undefined);
  assert.deepEqual(store.get("a"), deny);
  assert.deepEqual(store.get("c"), allow);
});
