// SPDX-License-Identifier: Apache-2.0
/**
 * Environment-driven configuration. Loads a local `.env` if present (via the
 * built-in Node loader — no dotenv dependency), then reads process.env.
 */

import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type { LogLevel } from "./logger.ts";

export interface Config {
  port: number;
  host: string;
  rulesFile: string;
  /** Current signing secret (with whsec_ prefix), or null if unset. */
  signingSecret: string | null;
  /** Previous secret during rotation, or null. */
  signingSecretPrevious: string | null;
  /** Accept unsigned requests (bootstrap only, before the org's first save). */
  allowUnsigned: boolean;
  logLevel: LogLevel;
  logMatchSnippet: boolean;
  maxBodyBytes: number;
  timestampToleranceSeconds: number;
}

function bool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  return /^(1|true|yes|on)$/i.test(value.trim());
}

function int(value: string | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  const n = Number.parseInt(value.trim(), 10);
  return Number.isFinite(n) ? n : fallback;
}

function nonEmpty(value: string | undefined): string | null {
  if (value === undefined) return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function logLevel(value: string | undefined): LogLevel {
  const v = (value ?? "info").trim().toLowerCase();
  return v === "debug" || v === "info" || v === "warn" || v === "error" ? v : "info";
}

/** Load .env (if present) using Node's built-in parser, then read config. */
export function loadConfig(envFile = ".env"): Config {
  const envPath = resolve(process.cwd(), envFile);
  if (existsSync(envPath)) {
    try {
      // Available since Node 20.12 / 21.7.
      process.loadEnvFile(envPath);
    } catch {
      // Non-fatal: fall back to the ambient environment.
    }
  }

  const env = process.env;
  return {
    port: int(env.PORT, 8000),
    host: nonEmpty(env.HOST) ?? "0.0.0.0",
    rulesFile: resolve(process.cwd(), nonEmpty(env.HEIMDALL_RULES_FILE) ?? "./config/rules.json"),
    signingSecret: nonEmpty(env.HEIMDALL_SIGNING_SECRET),
    signingSecretPrevious: nonEmpty(env.HEIMDALL_SIGNING_SECRET_PREVIOUS),
    allowUnsigned: bool(env.HEIMDALL_ALLOW_UNSIGNED, false),
    logLevel: logLevel(env.HEIMDALL_LOG_LEVEL),
    logMatchSnippet: bool(env.HEIMDALL_LOG_MATCH_SNIPPET, true),
    maxBodyBytes: int(env.HEIMDALL_MAX_BODY_BYTES, 10 * 1024 * 1024),
    timestampToleranceSeconds: int(env.HEIMDALL_TIMESTAMP_TOLERANCE_SECONDS, 300),
  };
}

/** Non-secret view of the config, safe to log at startup. */
export function redactConfig(config: Config): Record<string, unknown> {
  const mask = (s: string | null) =>
    s === null ? null : s.slice(0, 6) + "…(" + s.length + " chars)";
  return {
    port: config.port,
    host: config.host,
    rulesFile: config.rulesFile,
    signingSecret: mask(config.signingSecret),
    signingSecretPrevious: mask(config.signingSecretPrevious),
    allowUnsigned: config.allowUnsigned,
    logLevel: config.logLevel,
    logMatchSnippet: config.logMatchSnippet,
    maxBodyBytes: config.maxBodyBytes,
    timestampToleranceSeconds: config.timestampToleranceSeconds,
  };
}
