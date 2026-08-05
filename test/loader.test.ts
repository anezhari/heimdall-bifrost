// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRulesetManager, validateRuleset } from "../src/rules/loader.ts";
import { setLogLevel } from "../src/logger.ts";

setLogLevel("error"); // keep hot-reload info logs out of the test output

test("validateRuleset fills defaults for a minimal ruleset", () => {
  const rs = validateRuleset({ rules: [] });
  assert.equal(rs.version, 1);
  assert.equal(rs.defaultAction, "allow");
  assert.ok(rs.defaultDenyReason.length > 0);
  assert.deepEqual(rs.scan.roles, ["user", "assistant"]);
  assert.equal(rs.scan.includeAttachments, true);
});

test("validateRuleset normalizes a full rule", () => {
  const rs = validateRuleset({
    defaultAction: "deny",
    scan: { roles: ["user"], includeToolResults: false },
    rules: [
      {
        id: "r1",
        action: "deny",
        denyReason: "no",
        referenceIdPrefix: "pci",
        when: { applications: ["claude-code"], models: ["claude-opus-*"], roles: ["user"] },
        match: {
          mode: "all",
          patterns: [
            { type: "keyword", values: ["x"] },
            { type: "builtin", detector: "us_ssn" },
          ],
        },
      },
    ],
  });
  assert.equal(rs.defaultAction, "deny");
  assert.equal(rs.scan.includeToolResults, false);
  assert.equal(rs.rules[0]?.match?.mode, "all");
  assert.equal(rs.rules[0]?.match?.patterns.length, 2);
});

test("validateRuleset rejects structurally invalid rulesets", () => {
  const bad: unknown[] = [
    42,
    { rules: "nope" },
    { version: 2, rules: [] },
    { defaultAction: "maybe", rules: [] },
    { rules: [{ id: "", action: "deny" }] },
    { rules: [{ id: "a", action: "block" }] },
    { rules: [{ id: "a", action: "deny", enabled: "yes" }] },
    { rules: [{ id: "a", action: "deny", referenceIdPrefix: "bad space" }] },
    { rules: [{ id: "a", action: "deny", when: { roles: ["system"] } }] },
    { rules: [{ id: "a", action: "deny", match: { patterns: [] } }] },
    {
      rules: [{ id: "a", action: "deny", match: { patterns: [{ type: "keyword", values: [] }] } }],
    },
    {
      rules: [
        {
          id: "a",
          action: "deny",
          match: { patterns: [{ type: "builtin", detector: "no_such" }] },
        },
      ],
    },
    {
      rules: [{ id: "a", action: "deny", match: { patterns: [{ type: "regex", pattern: "(" }] } }],
    },
    {
      rules: [
        { id: "dup", action: "allow" },
        { id: "dup", action: "deny" },
      ],
    },
    { scan: { roles: ["nobody"] }, rules: [] },
  ];
  for (const input of bad) {
    assert.throws(() => validateRuleset(input), `expected throw for ${JSON.stringify(input)}`);
  }
});

test("createRulesetManager loads, reloads on demand, and keeps last-good on a bad edit", () => {
  const dir = mkdtempSync(join(tmpdir(), "heimdall-rules-"));
  const path = join(dir, "rules.json");
  try {
    writeFileSync(
      path,
      JSON.stringify({
        rules: [
          { id: "a", action: "deny", match: { patterns: [{ type: "keyword", values: ["x"] }] } },
        ],
      }),
    );
    const mgr = createRulesetManager(path);
    assert.equal(mgr.raw().rules.length, 1);
    assert.equal(mgr.current().rules.length, 1);

    // A valid edit is picked up by an explicit reload().
    writeFileSync(
      path,
      JSON.stringify({
        rules: [
          { id: "a", action: "deny" },
          { id: "b", action: "allow" },
        ],
      }),
    );
    mgr.reload();
    assert.equal(mgr.raw().rules.length, 2);

    // A broken edit is rejected; the previous good ruleset is retained.
    writeFileSync(path, "{ this is not json");
    mgr.reload();
    assert.equal(mgr.raw().rules.length, 2);

    mgr.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("createRulesetManager throws on an invalid initial ruleset (refuse to start)", () => {
  const dir = mkdtempSync(join(tmpdir(), "heimdall-rules-"));
  const path = join(dir, "rules.json");
  try {
    writeFileSync(path, "{ broken");
    assert.throws(() => createRulesetManager(path));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("createRulesetManager throws when the file does not exist", () => {
  assert.throws(() => createRulesetManager(join(tmpdir(), "definitely-missing-heimdall.json")));
});
