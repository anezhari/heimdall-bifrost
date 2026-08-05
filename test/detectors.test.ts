// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { DETECTORS } from "../src/rules/detectors.ts";

test("credit_card matches a Luhn-valid number and its formatting", () => {
  assert.ok(DETECTORS.credit_card("pay with 4242 4242 4242 4242 today"));
  assert.ok(DETECTORS.credit_card("card 4111-1111-1111-1111"));
});

test("credit_card ignores Luhn-invalid or short digit runs", () => {
  assert.equal(DETECTORS.credit_card("order number 1234 5678 9012 3456"), null);
  assert.equal(DETECTORS.credit_card("call 4242 4242"), null);
});

test("us_ssn requires delimiters and rejects invalid blocks", () => {
  assert.ok(DETECTORS.us_ssn("SSN 123-45-6789"));
  assert.equal(DETECTORS.us_ssn("000-45-6789"), null);
  assert.equal(DETECTORS.us_ssn("666-45-6789"), null);
  assert.equal(DETECTORS.us_ssn("123-00-6789"), null);
  assert.equal(DETECTORS.us_ssn("123456789"), null); // no delimiter
});

test("aws_access_key matches AKIA-style ids", () => {
  assert.ok(DETECTORS.aws_access_key("AKIAIOSFODNN7EXAMPLE"));
  assert.equal(DETECTORS.aws_access_key("not a key AKIA123"), null);
});

test("private_key_block matches PEM headers", () => {
  assert.ok(DETECTORS.private_key_block("-----BEGIN RSA PRIVATE KEY-----"));
  assert.ok(DETECTORS.private_key_block("-----BEGIN OPENSSH PRIVATE KEY-----"));
  assert.ok(DETECTORS.private_key_block("-----BEGIN PRIVATE KEY-----"));
});

test("generic_api_key matches key-ish assignments, not prose", () => {
  assert.ok(DETECTORS.generic_api_key('api_key = "sk-ABCDEF0123456789abcd"'));
  assert.ok(DETECTORS.generic_api_key("AUTH_TOKEN: 9f8c7b6a5d4e3f2a1b0c9d8e"));
  assert.equal(DETECTORS.generic_api_key("the secret to success is hard work"), null);
});

test("ipv4 matches valid dotted quads only", () => {
  assert.ok(DETECTORS.ipv4("host 10.0.0.1 down"));
  assert.equal(DETECTORS.ipv4("version 1.2.3"), null);
  assert.equal(DETECTORS.ipv4("999.1.1.1"), null);
});
