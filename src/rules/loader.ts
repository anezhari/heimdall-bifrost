// SPDX-License-Identifier: Apache-2.0
/**
 * Load, validate, normalize, and hot-reload the ruleset JSON.
 *
 * Validation is hand-rolled (no schema-validator dependency) and strict: a
 * ruleset that fails validation is rejected with a precise error. On hot
 * reload, a bad edit is logged and the last known-good ruleset is retained, so
 * a typo in production never silently disables enforcement.
 */

import { watch, readFileSync } from "node:fs";
import { compileRuleset, type CompiledRuleset } from "./engine.ts";
import { log } from "../logger.ts";
import type { BuiltinDetector, Pattern, Role, Rule, Ruleset, ScanConfig } from "../types.ts";

class RulesetError extends Error {}

const VALID_DETECTORS: ReadonlySet<string> = new Set<BuiltinDetector>([
  "credit_card",
  "us_ssn",
  "aws_access_key",
  "private_key_block",
  "generic_api_key",
  "email_address",
  "ipv4",
]);

const VALID_ROLES: ReadonlySet<string> = new Set<Role>(["user", "assistant"]);

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function asStringArray(v: unknown, ctx: string): string[] {
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) {
    throw new RulesetError(`${ctx} must be an array of strings`);
  }
  return v as string[];
}

function validatePattern(raw: unknown, ctx: string): Pattern {
  if (!isObject(raw)) throw new RulesetError(`${ctx} must be an object`);
  const type = raw.type;
  switch (type) {
    case "keyword": {
      const values = asStringArray(raw.values, `${ctx}.values`);
      if (values.length === 0) throw new RulesetError(`${ctx}.values must be non-empty`);
      return {
        type: "keyword",
        values,
        caseSensitive: raw.caseSensitive === true,
        wholeWord: raw.wholeWord === true,
      };
    }
    case "regex": {
      if (typeof raw.pattern !== "string" || raw.pattern.length === 0) {
        throw new RulesetError(`${ctx}.pattern must be a non-empty string`);
      }
      const flags = raw.flags === undefined ? "i" : raw.flags;
      if (typeof flags !== "string" || !/^[gimsuy]*$/.test(flags)) {
        throw new RulesetError(`${ctx}.flags is invalid`);
      }
      try {
        new RegExp(raw.pattern, flags.replace(/[gy]/g, ""));
      } catch (e) {
        throw new RulesetError(`${ctx}.pattern failed to compile: ${(e as Error).message}`);
      }
      return { type: "regex", pattern: raw.pattern, flags };
    }
    case "builtin": {
      if (typeof raw.detector !== "string" || !VALID_DETECTORS.has(raw.detector)) {
        throw new RulesetError(
          `${ctx}.detector must be one of: ${[...VALID_DETECTORS].join(", ")}`,
        );
      }
      return { type: "builtin", detector: raw.detector as BuiltinDetector };
    }
    default:
      throw new RulesetError(`${ctx}.type must be "keyword", "regex", or "builtin"`);
  }
}

function validateRule(raw: unknown, ctx: string): Rule {
  if (!isObject(raw)) throw new RulesetError(`${ctx} must be an object`);

  if (typeof raw.id !== "string" || raw.id.length === 0) {
    throw new RulesetError(`${ctx}.id must be a non-empty string`);
  }
  if (raw.action !== "allow" && raw.action !== "deny") {
    throw new RulesetError(`${ctx}.action must be "allow" or "deny"`);
  }
  if (raw.enabled !== undefined && typeof raw.enabled !== "boolean") {
    throw new RulesetError(`${ctx}.enabled must be a boolean`);
  }
  if (raw.denyReason !== undefined && typeof raw.denyReason !== "string") {
    throw new RulesetError(`${ctx}.denyReason must be a string`);
  }
  if (raw.referenceIdPrefix !== undefined) {
    if (
      typeof raw.referenceIdPrefix !== "string" ||
      !/^[A-Za-z0-9._:/-]*$/.test(raw.referenceIdPrefix)
    ) {
      throw new RulesetError(`${ctx}.referenceIdPrefix may only contain [A-Za-z0-9._:/-]`);
    }
  }

  const rule: Rule = {
    id: raw.id,
    action: raw.action,
    ...(raw.description !== undefined ? { description: String(raw.description) } : {}),
    ...(raw.enabled !== undefined ? { enabled: raw.enabled } : {}),
    ...(raw.denyReason !== undefined ? { denyReason: raw.denyReason } : {}),
    ...(raw.referenceIdPrefix !== undefined ? { referenceIdPrefix: raw.referenceIdPrefix } : {}),
  };

  if (raw.when !== undefined) {
    if (!isObject(raw.when)) throw new RulesetError(`${ctx}.when must be an object`);
    const when: Rule["when"] = {};
    if (raw.when.applications !== undefined)
      when.applications = asStringArray(raw.when.applications, `${ctx}.when.applications`);
    if (raw.when.models !== undefined)
      when.models = asStringArray(raw.when.models, `${ctx}.when.models`);
    if (raw.when.actorEmails !== undefined)
      when.actorEmails = asStringArray(raw.when.actorEmails, `${ctx}.when.actorEmails`);
    if (raw.when.actorEmailDomains !== undefined)
      when.actorEmailDomains = asStringArray(
        raw.when.actorEmailDomains,
        `${ctx}.when.actorEmailDomains`,
      );
    if (raw.when.roles !== undefined) {
      const roles = asStringArray(raw.when.roles, `${ctx}.when.roles`);
      for (const r of roles) {
        if (!VALID_ROLES.has(r))
          throw new RulesetError(`${ctx}.when.roles has invalid role "${r}"`);
      }
      when.roles = roles as Role[];
    }
    rule.when = when;
  }

  if (raw.match !== undefined) {
    if (!isObject(raw.match)) throw new RulesetError(`${ctx}.match must be an object`);
    const mode = raw.match.mode ?? "any";
    if (mode !== "any" && mode !== "all") {
      throw new RulesetError(`${ctx}.match.mode must be "any" or "all"`);
    }
    if (!Array.isArray(raw.match.patterns) || raw.match.patterns.length === 0) {
      throw new RulesetError(`${ctx}.match.patterns must be a non-empty array`);
    }
    rule.match = {
      mode,
      patterns: raw.match.patterns.map((p, i) => validatePattern(p, `${ctx}.match.patterns[${i}]`)),
    };
  }

  return rule;
}

function validateScan(raw: unknown): ScanConfig {
  const defaults: ScanConfig = {
    roles: ["user", "assistant"],
    includeText: true,
    includeToolUse: true,
    includeToolResults: true,
    includeAttachments: true,
  };
  if (raw === undefined) return defaults;
  if (!isObject(raw)) throw new RulesetError(`"scan" must be an object`);

  const scan = { ...defaults };
  if (raw.roles !== undefined) {
    const roles = asStringArray(raw.roles, `scan.roles`);
    for (const r of roles) {
      if (!VALID_ROLES.has(r)) throw new RulesetError(`scan.roles has invalid role "${r}"`);
    }
    scan.roles = roles as Role[];
  }
  for (const key of [
    "includeText",
    "includeToolUse",
    "includeToolResults",
    "includeAttachments",
  ] as const) {
    if (raw[key] !== undefined) {
      if (typeof raw[key] !== "boolean") throw new RulesetError(`scan.${key} must be a boolean`);
      scan[key] = raw[key] as boolean;
    }
  }
  return scan;
}

/** Validate a parsed JSON value into a normalized, defaults-filled Ruleset. */
export function validateRuleset(raw: unknown): Ruleset {
  if (!isObject(raw)) throw new RulesetError("ruleset must be a JSON object");

  if (raw.version !== undefined && raw.version !== 1) {
    throw new RulesetError(`unsupported ruleset version: ${String(raw.version)} (expected 1)`);
  }
  const defaultAction = raw.defaultAction ?? "allow";
  if (defaultAction !== "allow" && defaultAction !== "deny") {
    throw new RulesetError(`"defaultAction" must be "allow" or "deny"`);
  }
  const defaultDenyReason =
    raw.defaultDenyReason !== undefined
      ? String(raw.defaultDenyReason)
      : "This request was blocked by your organization's data policy.";

  if (!Array.isArray(raw.rules)) throw new RulesetError(`"rules" must be an array`);

  const seen = new Set<string>();
  const rules = raw.rules.map((r, i) => {
    const rule = validateRule(r, `rules[${i}]`);
    if (seen.has(rule.id)) throw new RulesetError(`duplicate rule id "${rule.id}"`);
    seen.add(rule.id);
    return rule;
  });

  return {
    version: 1,
    defaultAction,
    defaultDenyReason,
    scan: validateScan(raw.scan),
    rules,
  };
}

function parseFile(path: string): Ruleset {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    throw new RulesetError(`cannot read rules file "${path}": ${(e as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    throw new RulesetError(`rules file "${path}" is not valid JSON: ${(e as Error).message}`);
  }
  return validateRuleset(parsed);
}

export interface RulesetManager {
  current(): CompiledRuleset;
  raw(): Ruleset;
  reload(): void;
  close(): void;
}

/**
 * Create a manager that loads the ruleset now (throwing on failure so a broken
 * ruleset never starts the server) and watches the file for hot reloads.
 */
export function createRulesetManager(path: string): RulesetManager {
  let ruleset = parseFile(path); // throws on first-load failure
  let compiled = compileRuleset(ruleset);
  log.info("ruleset loaded", {
    path,
    rules: ruleset.rules.length,
    defaultAction: ruleset.defaultAction,
  });

  const reload = () => {
    try {
      const next = parseFile(path);
      ruleset = next;
      compiled = compileRuleset(next);
      log.info("ruleset reloaded", { path, rules: next.rules.length });
    } catch (e) {
      log.error("ruleset reload failed; keeping previous ruleset", {
        path,
        error: (e as Error).message,
      });
    }
  };

  // Debounced fs.watch: editors often emit several events per save.
  let timer: NodeJS.Timeout | null = null;
  let watcher: ReturnType<typeof watch> | null = null;
  try {
    watcher = watch(path, () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(reload, 200);
    });
    watcher.on("error", (e) => log.warn("rules file watcher error", { error: e.message }));
  } catch (e) {
    log.warn("could not watch rules file; hot reload disabled", {
      path,
      error: (e as Error).message,
    });
  }

  return {
    current: () => compiled,
    raw: () => ruleset,
    reload,
    close: () => {
      if (timer) clearTimeout(timer);
      watcher?.close();
    },
  };
}
