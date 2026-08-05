// SPDX-License-Identifier: Apache-2.0
/**
 * Wire types for the Anthropic Inference Hooks protocol and the Heimdall
 * Bifrost ruleset. Field names mirror the "prompt frame" and verdict schemas
 * documented at platform.claude.com/docs/en/manage-claude/inference-hooks-endpoint.
 *
 * Everything here is written to be forward-compatible: unknown fields, unknown
 * block `type`s, unknown `source.application` values, and unknown top-level
 * event `type`s must never cause the server to reject a request.
 */

// ---------------------------------------------------------------------------
// Inbound: the prompt frame Anthropic POSTs to us.
// ---------------------------------------------------------------------------

export type Role = "user" | "assistant";

export interface TextBlock {
  type: "text";
  text: string;
}

export interface ToolUseBlock {
  type: "tool_use";
  id?: string;
  tool_name?: string;
  input?: unknown;
}

export interface ToolResultBlock {
  type: "tool_result";
  content?: string;
  is_error?: boolean;
  tool_name?: string;
  tool_use_id?: string;
}

export interface AttachmentBlock {
  type: "attachment";
  file_name?: string;
  media_type?: string;
  size_bytes?: number;
  text?: string;
}

/** A block whose `type` we don't recognize. Only `type` is guaranteed. */
export interface UnknownBlock {
  type: string;
  [key: string]: unknown;
}

export type ContentBlock =
  TextBlock | ToolUseBlock | ToolResultBlock | AttachmentBlock | UnknownBlock;

export interface Message {
  role: Role | string;
  content: ContentBlock[];
}

export interface Actor {
  /** `"user"` is the only kind sent today; treat unknown kinds gracefully. */
  type: string;
  id: string | null;
  email_address: string | null;
}

export interface Source {
  /** Open string, e.g. "claude-ai", "claude-code", "config-test". */
  application: string;
}

export interface PromptFrame {
  type: string; // "prompt" today
  request_id: string;
  tenant_id: string | null;
  actor: Actor;
  source: Source;
  messages: Message[];
  session_id: string | null;
  model: string | null;
  metadata?: Record<string, string>;
}

// ---------------------------------------------------------------------------
// Outbound: the verdict we return.
// ---------------------------------------------------------------------------

export type VerdictAction = "allow" | "deny";

export interface Verdict {
  action: VerdictAction;
  /** Present (and shown to the user) only on deny. Truncated to 500 chars. */
  deny_reason?: string;
  /** Opaque, recorded in the Activity Feed. [A-Za-z0-9._:/-], max 50 chars. */
  reference_id?: string;
}

// ---------------------------------------------------------------------------
// Ruleset (config/rules.json).
// ---------------------------------------------------------------------------

export type BuiltinDetector =
  | "credit_card"
  | "us_ssn"
  | "aws_access_key"
  | "private_key_block"
  | "generic_api_key"
  | "email_address"
  | "ipv4";

export interface KeywordPattern {
  type: "keyword";
  values: string[];
  caseSensitive?: boolean;
  wholeWord?: boolean;
}

export interface RegexPattern {
  type: "regex";
  pattern: string;
  flags?: string;
}

export interface BuiltinPattern {
  type: "builtin";
  detector: BuiltinDetector;
}

export type Pattern = KeywordPattern | RegexPattern | BuiltinPattern;

export interface MatchSpec {
  mode?: "any" | "all";
  patterns: Pattern[];
}

export interface RuleWhen {
  applications?: string[];
  models?: string[];
  actorEmails?: string[];
  actorEmailDomains?: string[];
  roles?: Role[];
}

export interface Rule {
  id: string;
  description?: string;
  enabled?: boolean;
  action: VerdictAction;
  denyReason?: string;
  referenceIdPrefix?: string;
  when?: RuleWhen;
  match?: MatchSpec;
}

export interface ScanConfig {
  roles: Role[];
  includeText: boolean;
  includeToolUse: boolean;
  includeToolResults: boolean;
  includeAttachments: boolean;
}

export interface Ruleset {
  version: number;
  defaultAction: VerdictAction;
  defaultDenyReason: string;
  scan: ScanConfig;
  rules: Rule[];
}

/** The engine's decision plus why, for logging/telemetry. */
export interface Decision {
  verdict: Verdict;
  matchedRuleId: string | null;
  reason: "rule" | "default";
  /** Redacted snippet of what matched, for logs only. Never sent to Anthropic. */
  evidence?: string;
}
