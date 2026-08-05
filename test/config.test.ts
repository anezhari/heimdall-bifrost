// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadConfig, redactConfig } from "../src/config.ts";

const KEYS = [
  "PORT",
  "HOST",
  "HEIMDALL_RULES_FILE",
  "HEIMDALL_SIGNING_SECRET",
  "HEIMDALL_SIGNING_SECRET_PREVIOUS",
  "HEIMDALL_ALLOW_UNSIGNED",
  "HEIMDALL_LOG_LEVEL",
  "HEIMDALL_LOG_MATCH_SNIPPET",
  "HEIMDALL_MAX_BODY_BYTES",
  "HEIMDALL_TIMESTAMP_TOLERANCE_SECONDS",
];

// Use a definitely-absent env file so loadConfig reads only what we set here.
const NO_ENV = "___heimdall_no_such_env___";

function withEnv(overrides: Record<string, string | undefined>, fn: () => void): void {
  const saved: Record<string, string | undefined> = {};
  for (const k of KEYS) saved[k] = process.env[k];
  // Clear all first so ambient env can't leak into a "defaults" assertion.
  for (const k of KEYS) delete process.env[k];
  for (const [k, v] of Object.entries(overrides)) {
    if (v !== undefined) process.env[k] = v;
  }
  try {
    fn();
  } finally {
    for (const k of KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

test("applies documented defaults when nothing is set", () => {
  withEnv({}, () => {
    const c = loadConfig(NO_ENV);
    assert.equal(c.port, 8000);
    assert.equal(c.host, "0.0.0.0");
    assert.equal(c.signingSecret, null);
    assert.equal(c.signingSecretPrevious, null);
    assert.equal(c.allowUnsigned, false);
    assert.equal(c.logLevel, "info");
    assert.equal(c.logMatchSnippet, true);
    assert.equal(c.maxBodyBytes, 10 * 1024 * 1024);
    assert.equal(c.timestampToleranceSeconds, 300);
    assert.ok(c.rulesFile.endsWith("rules.json"));
  });
});

test("reads overrides from the environment", () => {
  withEnv(
    {
      PORT: "9443",
      HOST: "127.0.0.1",
      HEIMDALL_SIGNING_SECRET: "whsec_abcdef",
      HEIMDALL_ALLOW_UNSIGNED: "true",
      HEIMDALL_LOG_LEVEL: "debug",
      HEIMDALL_MAX_BODY_BYTES: "2048",
      HEIMDALL_TIMESTAMP_TOLERANCE_SECONDS: "60",
    },
    () => {
      const c = loadConfig(NO_ENV);
      assert.equal(c.port, 9443);
      assert.equal(c.host, "127.0.0.1");
      assert.equal(c.signingSecret, "whsec_abcdef");
      assert.equal(c.allowUnsigned, true);
      assert.equal(c.logLevel, "debug");
      assert.equal(c.maxBodyBytes, 2048);
      assert.equal(c.timestampToleranceSeconds, 60);
    },
  );
});

test("parses boolean-ish values leniently", () => {
  for (const truthy of ["1", "true", "yes", "on", "TRUE", " On "]) {
    withEnv({ HEIMDALL_ALLOW_UNSIGNED: truthy }, () => {
      assert.equal(loadConfig(NO_ENV).allowUnsigned, true, `expected ${truthy} -> true`);
    });
  }
  for (const falsy of ["0", "false", "no", "off", "nonsense", ""]) {
    withEnv({ HEIMDALL_ALLOW_UNSIGNED: falsy }, () => {
      assert.equal(loadConfig(NO_ENV).allowUnsigned, false, `expected "${falsy}" -> false`);
    });
  }
});

test("falls back to the default for an unparseable integer", () => {
  withEnv({ PORT: "not-a-number" }, () => {
    assert.equal(loadConfig(NO_ENV).port, 8000);
  });
});

test("falls back to info for an invalid log level", () => {
  withEnv({ HEIMDALL_LOG_LEVEL: "verbose" }, () => {
    assert.equal(loadConfig(NO_ENV).logLevel, "info");
  });
});

test("redactConfig masks secrets and never exposes them in full", () => {
  withEnv({ HEIMDALL_SIGNING_SECRET: "whsec_supersecretvalue" }, () => {
    const c = loadConfig(NO_ENV);
    const redacted = redactConfig(c);
    assert.notEqual(redacted.signingSecret, c.signingSecret);
    assert.match(String(redacted.signingSecret), /^whsec_…\(\d+ chars\)$/);
    assert.equal(redacted.signingSecretPrevious, null);
    // Sanity: non-secret fields still present.
    assert.equal(redacted.port, c.port);
  });
});
