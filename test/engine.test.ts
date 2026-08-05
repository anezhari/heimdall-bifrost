// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { validateRuleset } from "../src/rules/loader.ts";
import { compileRuleset, evaluate } from "../src/rules/engine.ts";
import type { PromptFrame } from "../src/types.ts";

function frame(overrides: Partial<PromptFrame> = {}): PromptFrame {
  return {
    type: "prompt",
    request_id: "req_1",
    tenant_id: "t",
    actor: { type: "user", id: "u1", email_address: "alice@example.com" },
    source: { application: "claude-ai" },
    session_id: "s1",
    model: "claude-sonnet-4-5",
    messages: [{ role: "user", content: [{ type: "text", text: "hello world" }] }],
    metadata: {},
    ...overrides,
  };
}

function compile(raw: unknown) {
  return compileRuleset(validateRuleset(raw));
}

const detOnly = { genReferenceId: (p: string | undefined) => (p ? `${p}_TEST` : "TEST") };

test("defaults to allow when no rule fires", () => {
  const c = compile({ rules: [] });
  const d = evaluate(c, frame(), detOnly);
  assert.equal(d.verdict.action, "allow");
  assert.equal(d.reason, "default");
});

test("defaultAction deny blocks when nothing matches", () => {
  const c = compile({ defaultAction: "deny", defaultDenyReason: "nope", rules: [] });
  const d = evaluate(c, frame(), detOnly);
  assert.equal(d.verdict.action, "deny");
  assert.equal(d.verdict.deny_reason, "nope");
  assert.equal(d.verdict.reference_id, "default_TEST");
});

test("denies on a builtin credit_card match", () => {
  const c = compile({
    rules: [
      {
        id: "cc",
        action: "deny",
        denyReason: "no cards",
        referenceIdPrefix: "pci",
        match: { patterns: [{ type: "builtin", detector: "credit_card" }] },
      },
    ],
  });
  const f = frame({
    messages: [{ role: "user", content: [{ type: "text", text: "card 4242 4242 4242 4242" }] }],
  });
  const d = evaluate(c, f, detOnly);
  assert.equal(d.verdict.action, "deny");
  assert.equal(d.matchedRuleId, "cc");
  assert.equal(d.verdict.reference_id, "pci_TEST");
  assert.ok(d.evidence && d.evidence.includes("…"));
});

test("an allow rule earlier in the list overrides a later deny", () => {
  const c = compile({
    rules: [
      { id: "vip", action: "allow", when: { actorEmailDomains: ["example.com"] } },
      {
        id: "cc",
        action: "deny",
        match: { patterns: [{ type: "builtin", detector: "credit_card" }] },
      },
    ],
  });
  const f = frame({
    messages: [{ role: "user", content: [{ type: "text", text: "card 4242 4242 4242 4242" }] }],
  });
  const d = evaluate(c, f, detOnly);
  assert.equal(d.verdict.action, "allow");
  assert.equal(d.matchedRuleId, "vip");
});

test("when.applications gates a rule", () => {
  const c = compile({
    rules: [
      {
        id: "code-only",
        action: "deny",
        when: { applications: ["claude-code"] },
        match: { patterns: [{ type: "keyword", values: ["secret"] }] },
      },
    ],
  });
  const text = "the secret plan";
  assert.equal(
    evaluate(
      c,
      frame({
        source: { application: "claude-ai" },
        messages: [{ role: "user", content: [{ type: "text", text }] }],
      }),
      detOnly,
    ).verdict.action,
    "allow",
  );
  assert.equal(
    evaluate(
      c,
      frame({
        source: { application: "claude-code" },
        messages: [{ role: "user", content: [{ type: "text", text }] }],
      }),
      detOnly,
    ).verdict.action,
    "deny",
  );
});

test("model wildcard in when.models", () => {
  const c = compile({
    rules: [
      {
        id: "opus-block",
        action: "deny",
        when: { models: ["claude-opus-*"] },
        match: { patterns: [{ type: "keyword", values: ["x"] }] },
      },
    ],
  });
  const mk = (model: string) =>
    frame({ model, messages: [{ role: "user", content: [{ type: "text", text: "x" }] }] });
  assert.equal(evaluate(c, mk("claude-opus-4-8"), detOnly).verdict.action, "deny");
  assert.equal(evaluate(c, mk("claude-sonnet-4-5"), detOnly).verdict.action, "allow");
});

test("match mode 'all' requires every pattern to hit", () => {
  const c = compile({
    rules: [
      {
        id: "both",
        action: "deny",
        match: {
          mode: "all",
          patterns: [
            { type: "keyword", values: ["alpha"] },
            { type: "keyword", values: ["omega"] },
          ],
        },
      },
    ],
  });
  const only = frame({
    messages: [{ role: "user", content: [{ type: "text", text: "alpha only" }] }],
  });
  const both = frame({
    messages: [{ role: "user", content: [{ type: "text", text: "alpha and omega" }] }],
  });
  assert.equal(evaluate(c, only, detOnly).verdict.action, "allow");
  assert.equal(evaluate(c, both, detOnly).verdict.action, "deny");
});

test("when.roles restricts scanning to the given roles", () => {
  const c = compile({
    rules: [
      {
        id: "user-only",
        action: "deny",
        when: { roles: ["user"] },
        match: { patterns: [{ type: "keyword", values: ["banned"] }] },
      },
    ],
  });
  const inAssistant = frame({
    messages: [{ role: "assistant", content: [{ type: "text", text: "this is banned" }] }],
  });
  const inUser = frame({
    messages: [{ role: "user", content: [{ type: "text", text: "this is banned" }] }],
  });
  assert.equal(evaluate(c, inAssistant, detOnly).verdict.action, "allow");
  assert.equal(evaluate(c, inUser, detOnly).verdict.action, "deny");
});

test("keyword wholeWord avoids substring false positives", () => {
  const c = compile({
    rules: [
      {
        id: "wholeword",
        action: "deny",
        match: { patterns: [{ type: "keyword", values: ["cat"], wholeWord: true }] },
      },
    ],
  });
  assert.equal(
    evaluate(
      c,
      frame({ messages: [{ role: "user", content: [{ type: "text", text: "concatenate" }] }] }),
      detOnly,
    ).verdict.action,
    "allow",
  );
  assert.equal(
    evaluate(
      c,
      frame({ messages: [{ role: "user", content: [{ type: "text", text: "my cat" }] }] }),
      detOnly,
    ).verdict.action,
    "deny",
  );
});

test("attachment text is scanned, and disabled rules are skipped", () => {
  const c = compile({
    rules: [
      {
        id: "disabled",
        action: "deny",
        enabled: false,
        match: { patterns: [{ type: "keyword", values: ["hello"] }] },
      },
      {
        id: "attach",
        action: "deny",
        match: { patterns: [{ type: "regex", pattern: "revenue grew" }] },
      },
    ],
  });
  const f = frame({
    messages: [
      {
        role: "user",
        content: [
          { type: "text", text: "hello" },
          {
            type: "attachment",
            file_name: "r.pdf",
            media_type: "application/pdf",
            size_bytes: 1,
            text: "Q2 revenue grew 14%",
          },
        ],
      },
    ],
  });
  const d = evaluate(c, f, detOnly);
  assert.equal(d.verdict.action, "deny");
  assert.equal(d.matchedRuleId, "attach");
});

test("validateRuleset rejects a bad regex and duplicate ids", () => {
  assert.throws(() =>
    validateRuleset({
      rules: [{ id: "a", action: "deny", match: { patterns: [{ type: "regex", pattern: "(" }] } }],
    }),
  );
  assert.throws(() =>
    validateRuleset({
      rules: [
        { id: "dup", action: "allow" },
        { id: "dup", action: "deny" },
      ],
    }),
  );
});
