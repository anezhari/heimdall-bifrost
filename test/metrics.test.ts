// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { createMetrics } from "../src/metrics.ts";

test("counters render in Prometheus text format with labels", () => {
  const m = createMetrics();
  m.incRequest("allow");
  m.incRequest("allow");
  m.incRequest("deny");
  m.incVerdict("deny", "deny-credit-card");
  m.incSignatureFailure("no_match");

  const out = m.render();
  assert.match(out, /heimdall_requests_total\{result="allow"\} 2/);
  assert.match(out, /heimdall_requests_total\{result="deny"\} 1/);
  assert.match(out, /heimdall_verdicts_total\{action="deny",rule="deny-credit-card"\} 1/);
  assert.match(out, /heimdall_signature_failures_total\{reason="no_match"\} 1/);
  assert.match(out, /# TYPE heimdall_requests_total counter/);
});

test("verdict with no matched rule is labelled rule=none", () => {
  const m = createMetrics();
  m.incVerdict("allow", null);
  assert.match(m.render(), /heimdall_verdicts_total\{action="allow",rule="none"\} 1/);
});

test("duration histogram buckets are cumulative and expose sum/count", () => {
  const m = createMetrics();
  m.observeDurationMs(3); // <= 5
  m.observeDurationMs(7); // <= 10
  m.observeDurationMs(4000); // +Inf
  const out = m.render();

  // le="5" counts one; le="10" is cumulative so counts two.
  assert.match(out, /heimdall_request_duration_ms_bucket\{le="5"\} 1/);
  assert.match(out, /heimdall_request_duration_ms_bucket\{le="10"\} 2/);
  assert.match(out, /heimdall_request_duration_ms_bucket\{le="\+Inf"\} 3/);
  assert.match(out, /heimdall_request_duration_ms_count 3/);
  assert.match(out, /heimdall_request_duration_ms_sum 4010/);
});

test("label values are escaped", () => {
  const m = createMetrics();
  m.incSignatureFailure('weird"reason');
  assert.match(m.render(), /reason="weird\\"reason"/);
});

test("an empty registry still renders zero-valued counters and a histogram", () => {
  const out = createMetrics().render();
  assert.match(out, /heimdall_requests_total 0/);
  assert.match(out, /heimdall_request_duration_ms_count 0/);
});
