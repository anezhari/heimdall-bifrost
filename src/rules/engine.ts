// SPDX-License-Identifier: Apache-2.0
/**
 * The decision engine. A ruleset is compiled once (regexes built, keyword
 * matchers lowercased) and then evaluated against each prompt frame.
 *
 * Evaluation model: rules are tried top to bottom; the FIRST rule that fires
 * decides the outcome (an `allow` rule short-circuits as an exception/override,
 * a `deny` rule blocks). If no rule fires, the ruleset's `defaultAction` wins.
 */

import { DETECTORS } from "./detectors.ts";
import { extractSegments, type Segment } from "./extract.ts";
import type { Decision, PromptFrame, Role, Rule, Ruleset, Pattern } from "../types.ts";

interface CompiledPattern {
  label: string;
  test: (text: string) => string | null;
}

interface CompiledRule {
  id: string;
  action: "allow" | "deny";
  denyReason: string | undefined;
  referenceIdPrefix: string | undefined;
  when: {
    applications?: Set<string>;
    models?: string[]; // may contain trailing-* wildcards
    actorEmails?: Set<string>;
    actorEmailDomains?: Set<string>;
  };
  roleFilter: Set<Role> | null;
  match: { mode: "any" | "all"; patterns: CompiledPattern[] } | null;
}

export interface CompiledRuleset {
  defaultAction: "allow" | "deny";
  defaultDenyReason: string;
  scan: Ruleset["scan"];
  rules: CompiledRule[];
}

export interface EvaluateOptions {
  /** Builds an opaque reference_id from a rule's prefix. Injected for testing. */
  genReferenceId?: (prefix: string | undefined) => string | undefined;
}

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

function compilePattern(pattern: Pattern): CompiledPattern {
  switch (pattern.type) {
    case "keyword": {
      const caseSensitive = pattern.caseSensitive === true;
      const wholeWord = pattern.wholeWord === true;
      const needles = pattern.values.map((v) => (caseSensitive ? v : v.toLowerCase()));
      return {
        label: `keyword(${pattern.values.join("|")})`,
        test: (text) => {
          const hay = caseSensitive ? text : text.toLowerCase();
          for (let i = 0; i < needles.length; i++) {
            const needle = needles[i]!;
            const idx = hay.indexOf(needle);
            if (idx === -1) continue;
            if (wholeWord) {
              const before = idx === 0 ? "" : hay[idx - 1]!;
              const after = hay[idx + needle.length] ?? "";
              const boundary = (c: string) => c === "" || !/[a-z0-9_]/i.test(c);
              if (!boundary(before) || !boundary(after)) continue;
            }
            return pattern.values[i]!; // report the original-cased needle
          }
          return null;
        },
      };
    }

    case "regex": {
      // Compile once; strip the global flag so lastIndex state can't leak
      // between calls, then test with a fresh search each time.
      const flags = (pattern.flags ?? "i").replace(/[gy]/g, "");
      const re = new RegExp(pattern.pattern, flags);
      return {
        label: `regex(/${pattern.pattern}/${flags})`,
        test: (text) => {
          const m = re.exec(text);
          return m ? m[0] : null;
        },
      };
    }

    case "builtin": {
      const detector = DETECTORS[pattern.detector];
      return {
        label: `builtin(${pattern.detector})`,
        test: (text) => (detector ? detector(text) : null),
      };
    }
  }
}

function compileRule(rule: Rule): CompiledRule {
  const when = rule.when ?? {};
  return {
    id: rule.id,
    action: rule.action,
    denyReason: rule.denyReason,
    referenceIdPrefix: rule.referenceIdPrefix,
    when: {
      applications: when.applications ? new Set(when.applications) : undefined,
      models: when.models,
      actorEmails: when.actorEmails
        ? new Set(when.actorEmails.map((e) => e.toLowerCase()))
        : undefined,
      actorEmailDomains: when.actorEmailDomains
        ? new Set(when.actorEmailDomains.map((d) => d.toLowerCase()))
        : undefined,
    },
    roleFilter: when.roles && when.roles.length > 0 ? new Set(when.roles) : null,
    match: rule.match
      ? {
          mode: rule.match.mode ?? "any",
          patterns: rule.match.patterns.map(compilePattern),
        }
      : null,
  };
}

export function compileRuleset(ruleset: Ruleset): CompiledRuleset {
  return {
    defaultAction: ruleset.defaultAction,
    defaultDenyReason: ruleset.defaultDenyReason,
    scan: ruleset.scan,
    rules: ruleset.rules.filter((r) => r.enabled !== false).map(compileRule),
  };
}

// ---------------------------------------------------------------------------
// Evaluation helpers
// ---------------------------------------------------------------------------

function emailDomain(email: string | null): string | null {
  if (!email) return null;
  const at = email.lastIndexOf("@");
  return at === -1 ? null : email.slice(at + 1).toLowerCase();
}

function modelMatches(patterns: string[], model: string | null): boolean {
  if (!model) return false;
  const m = model.toLowerCase();
  return patterns.some((p) => {
    const pat = p.toLowerCase();
    return pat.endsWith("*") ? m.startsWith(pat.slice(0, -1)) : m === pat;
  });
}

/** Returns true if the rule's gating filters all pass for this frame. */
function whenMatches(rule: CompiledRule, frame: PromptFrame): boolean {
  const { when } = rule;
  if (when.applications && !when.applications.has(frame.source?.application)) return false;
  if (when.models && !modelMatches(when.models, frame.model)) return false;
  if (when.actorEmails) {
    const email = frame.actor?.email_address?.toLowerCase() ?? null;
    if (!email || !when.actorEmails.has(email)) return false;
  }
  if (when.actorEmailDomains) {
    const domain = emailDomain(frame.actor?.email_address ?? null);
    if (!domain || !when.actorEmailDomains.has(domain)) return false;
  }
  return true;
}

interface PatternHit {
  label: string;
  evidence: string;
}

/** Test a rule's content patterns against the (role-filtered) segments. */
function contentMatches(
  match: NonNullable<CompiledRule["match"]>,
  segments: Segment[],
): PatternHit | null {
  let firstHit: PatternHit | null = null;
  let matchedCount = 0;

  for (const pattern of match.patterns) {
    let hitForThisPattern: PatternHit | null = null;
    for (const segment of segments) {
      const found = pattern.test(segment.text);
      if (found !== null) {
        hitForThisPattern = { label: pattern.label, evidence: found };
        break;
      }
    }
    if (hitForThisPattern) {
      matchedCount++;
      if (!firstHit) firstHit = hitForThisPattern;
      if (match.mode === "any") return firstHit;
    } else if (match.mode === "all") {
      return null; // a required pattern didn't match
    }
  }

  if (match.mode === "all") {
    return matchedCount === match.patterns.length ? firstHit : null;
  }
  return null; // mode "any" with no hit
}

function redact(evidence: string): string {
  const s = evidence.replace(/\s+/g, " ").trim();
  if (s.length <= 8) return "*".repeat(s.length);
  return s.slice(0, 3) + "…" + s.slice(-2) + ` (${s.length} chars)`;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function evaluate(
  compiled: CompiledRuleset,
  frame: PromptFrame,
  options: EvaluateOptions = {},
): Decision {
  const allSegments = extractSegments(frame, compiled.scan);

  for (const rule of compiled.rules) {
    if (!whenMatches(rule, frame)) continue;

    if (rule.match) {
      const segments = rule.roleFilter
        ? allSegments.filter((s) => rule.roleFilter!.has(s.role as Role))
        : allSegments;
      const hit = contentMatches(rule.match, segments);
      if (!hit) continue;

      // Rule fired on content.
      if (rule.action === "allow") {
        return {
          verdict: { action: "allow" },
          matchedRuleId: rule.id,
          reason: "rule",
          evidence: redact(hit.evidence),
        };
      }
      return {
        verdict: {
          action: "deny",
          deny_reason: rule.denyReason ?? compiled.defaultDenyReason,
          reference_id: options.genReferenceId?.(rule.referenceIdPrefix),
        },
        matchedRuleId: rule.id,
        reason: "rule",
        evidence: redact(hit.evidence),
      };
    }

    // No content match block: the rule fires on `when` gating alone.
    if (rule.action === "allow") {
      return { verdict: { action: "allow" }, matchedRuleId: rule.id, reason: "rule" };
    }
    return {
      verdict: {
        action: "deny",
        deny_reason: rule.denyReason ?? compiled.defaultDenyReason,
        reference_id: options.genReferenceId?.(rule.referenceIdPrefix),
      },
      matchedRuleId: rule.id,
      reason: "rule",
    };
  }

  // No rule fired.
  if (compiled.defaultAction === "deny") {
    return {
      verdict: {
        action: "deny",
        deny_reason: compiled.defaultDenyReason,
        reference_id: options.genReferenceId?.("default"),
      },
      matchedRuleId: null,
      reason: "default",
    };
  }
  return { verdict: { action: "allow" }, matchedRuleId: null, reason: "default" };
}
