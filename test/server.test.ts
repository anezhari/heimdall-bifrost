// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { request } from "node:http";
import type { Config } from "../src/config.ts";
import { compileRuleset, type CompiledRuleset } from "../src/rules/engine.ts";
import { validateRuleset, type RulesetManager } from "../src/rules/loader.ts";
import type { Ruleset } from "../src/types.ts";
import { createVerdictStore } from "../src/store.ts";
import { signBody } from "../src/signature.ts";
import { evaluateRequest, startServer, type Deps } from "../src/server.ts";

const SECRET = "whsec_" + randomBytes(24).toString("base64");
const NOW_MS = 1_700_000_000_000;

function makeConfig(overrides: Partial<Config> = {}): Config {
  return {
    port: 0,
    host: "127.0.0.1",
    rulesFile: "(fake)",
    signingSecret: SECRET,
    signingSecretPrevious: null,
    allowUnsigned: false,
    logLevel: "error",
    logMatchSnippet: true,
    maxBodyBytes: 10 * 1024 * 1024,
    timestampToleranceSeconds: 300,
    ...overrides,
  };
}

function fakeRules(raw: unknown): RulesetManager {
  const ruleset: Ruleset = validateRuleset(raw);
  const compiled: CompiledRuleset = compileRuleset(ruleset);
  return {
    current: () => compiled,
    raw: () => ruleset,
    reload: () => {},
    close: () => {},
  };
}

const CC_RULES = {
  rules: [
    {
      id: "cc",
      action: "deny",
      denyReason: "no cards",
      referenceIdPrefix: "pci",
      match: { patterns: [{ type: "builtin", detector: "credit_card" }] },
    },
  ],
};

function deps(config: Config, rulesRaw: unknown = CC_RULES, extra: Partial<Deps> = {}): Deps {
  return {
    config,
    rules: fakeRules(rulesRaw),
    store: extra.store ?? createVerdictStore(),
    now: extra.now ?? (() => NOW_MS),
    genReferenceId: extra.genReferenceId ?? ((p) => (p ? `${p}_X` : "X")),
  };
}

function signed(body: Buffer, id: string = randomUUID()) {
  return signBody(SECRET, id, Math.floor(NOW_MS / 1000), body);
}

test("rejects an unsigned request with 401 when allowUnsigned is false", () => {
  const body = Buffer.from(JSON.stringify({ type: "prompt", messages: [] }));
  const res = evaluateRequest(body, { "content-type": "application/json" }, deps(makeConfig()));
  assert.equal(res.status, 401);
  assert.equal(res.verdict, undefined);
});

test("accepts an unsigned request in bootstrap mode and evaluates it", () => {
  const frame = {
    type: "prompt",
    request_id: "req_boot",
    actor: {},
    source: { application: "config-test" },
    messages: [],
  };
  const body = Buffer.from(JSON.stringify(frame));
  const res = evaluateRequest(body, {}, deps(makeConfig({ allowUnsigned: true })));
  assert.equal(res.status, 200);
  assert.equal(res.verdict?.action, "allow");
});

test("a signed credit-card prompt is denied", () => {
  const frame = {
    type: "prompt",
    request_id: "req_cc",
    actor: { type: "user", id: "u", email_address: "a@b.com" },
    source: { application: "claude-ai" },
    messages: [{ role: "user", content: [{ type: "text", text: "pay 4242 4242 4242 4242" }] }],
  };
  const body = Buffer.from(JSON.stringify(frame));
  const res = evaluateRequest(body, signed(body), deps(makeConfig()));
  assert.equal(res.status, 200);
  assert.equal(res.verdict?.action, "deny");
  assert.equal(res.verdict?.deny_reason, "no cards");
  assert.equal(res.verdict?.reference_id, "pci_X");
});

test("a retry with the same webhook-id returns the cached verdict", () => {
  // A retry carries the same body + signature (so it re-verifies). To prove the
  // cache actually short-circuits, we send the identical signed request twice
  // but swap in a deny-everything ruleset for the second call via a shared
  // store: the cached ALLOW must win over what fresh evaluation would produce.
  const store = createVerdictStore();
  const frame = {
    type: "prompt",
    request_id: "req_dupe",
    actor: {},
    source: { application: "claude-ai" },
    messages: [{ role: "user", content: [{ type: "text", text: "hi" }] }],
  };
  const body = Buffer.from(JSON.stringify(frame));
  const headers = signed(body, "req_dupe");

  const allowAll = deps(makeConfig(), { rules: [] }, { store });
  const first = evaluateRequest(body, headers, allowAll);
  assert.equal(first.status, 200);
  assert.equal(first.verdict?.action, "allow");

  const denyAll = deps(
    makeConfig(),
    { defaultAction: "deny", defaultDenyReason: "x", rules: [] },
    { store },
  );
  const retry = evaluateRequest(body, headers, denyAll);
  assert.equal(retry.status, 200);
  assert.equal(retry.verdict?.action, "allow"); // from cache, not re-evaluated
});

test("an unrecognized event type is allowed (forward compatibility)", () => {
  const body = Buffer.from(JSON.stringify({ type: "response", request_id: "req_future" }));
  const res = evaluateRequest(body, signed(body, "req_future"), deps(makeConfig()));
  assert.equal(res.status, 200);
  assert.equal(res.verdict?.action, "allow");
});

test("a bad timestamp is rejected with 401", () => {
  const body = Buffer.from(JSON.stringify({ type: "prompt", messages: [] }));
  const headers = signBody(SECRET, "req_old", Math.floor(NOW_MS / 1000) - 10_000, body);
  const res = evaluateRequest(body, headers, deps(makeConfig()));
  assert.equal(res.status, 401);
});

// --- Real HTTP round trip -------------------------------------------------

function post(
  port: number,
  body: Buffer,
  headers: Record<string, string>,
): Promise<{ status: number; json: any }> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        hostname: "127.0.0.1",
        port,
        path: "/",
        method: "POST",
        headers: { "Content-Length": String(body.length), ...headers },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json: any = null;
          try {
            json = JSON.parse(text);
          } catch {
            /* leave null */
          }
          resolve({ status: res.statusCode ?? 0, json });
        });
      },
    );
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

function get(port: number, path: string): Promise<{ status: number; json: any }> {
  return new Promise((resolve, reject) => {
    const req = request({ hostname: "127.0.0.1", port, path, method: "GET" }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        let json: any = null;
        try {
          json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          /* */
        }
        resolve({ status: res.statusCode ?? 0, json });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

test("end-to-end over HTTP: allow, deny, health, and oversized body", async () => {
  const server = await startServer(deps(makeConfig({ maxBodyBytes: 1024 })));
  try {
    // health
    const health = await get(server.port, "/healthz");
    assert.equal(health.status, 200);
    assert.equal(health.json.status, "ok");

    // allow
    const okFrame = {
      type: "prompt",
      request_id: randomUUID(),
      actor: {},
      source: { application: "claude-ai" },
      messages: [{ role: "user", content: [{ type: "text", text: "hello" }] }],
    };
    const okBody = Buffer.from(JSON.stringify(okFrame));
    const okRes = await post(server.port, okBody, signed(okBody));
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.action, "allow");

    // deny
    const denyFrame = {
      ...okFrame,
      request_id: randomUUID(),
      messages: [{ role: "user", content: [{ type: "text", text: "card 4242 4242 4242 4242" }] }],
    };
    const denyBody = Buffer.from(JSON.stringify(denyFrame));
    const denyRes = await post(server.port, denyBody, signed(denyBody));
    assert.equal(denyRes.status, 200);
    assert.equal(denyRes.json.action, "deny");

    // oversized
    const big = Buffer.alloc(2048, 0x61);
    const bigRes = await post(server.port, big, { "content-type": "application/json" });
    assert.equal(bigRes.status, 413);
  } finally {
    await server.close();
  }
});

function getText(port: number, path: string): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const req = request({ hostname: "127.0.0.1", port, path, method: "GET" }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }),
      );
    });
    req.on("error", reject);
    req.end();
  });
}

test("end-to-end: readiness and metrics endpoints reflect handled traffic", async () => {
  const server = await startServer(deps(makeConfig()));
  try {
    const ready = await get(server.port, "/readyz");
    assert.equal(ready.status, 200);
    assert.equal(ready.json.status, "ready");
    assert.equal(ready.json.rules, 1); // CC_RULES has one rule

    // Drive one deny so the counters have something to show.
    const frame = {
      type: "prompt",
      request_id: randomUUID(),
      actor: {},
      source: { application: "claude-ai" },
      messages: [{ role: "user", content: [{ type: "text", text: "card 4242 4242 4242 4242" }] }],
    };
    const body = Buffer.from(JSON.stringify(frame));
    const denyRes = await post(server.port, body, signed(body));
    assert.equal(denyRes.json.action, "deny");

    // And one signature rejection.
    await post(server.port, Buffer.from("{}"), { "content-type": "application/json" });

    const metrics = await getText(server.port, "/metrics");
    assert.equal(metrics.status, 200);
    assert.match(metrics.text, /heimdall_verdicts_total\{action="deny",rule="cc"\} 1/);
    assert.match(metrics.text, /heimdall_requests_total\{result="deny"\} 1/);
    assert.match(metrics.text, /heimdall_signature_failures_total\{reason="unsigned"\} 1/);
    assert.match(metrics.text, /heimdall_request_duration_ms_count \d+/);
  } finally {
    await server.close();
  }
});
