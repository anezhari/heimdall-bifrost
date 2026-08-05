// SPDX-License-Identifier: Apache-2.0
/**
 * The HTTPS-facing (behind TLS termination) request path.
 *
 * `evaluateRequest` is the pure, socket-free core — given the raw body bytes
 * and headers it returns a status + verdict, and is exercised directly by the
 * tests. `startServer` wraps it in a node:http server that reads the body with
 * a hard size cap and writes the response.
 *
 * Posture: we only answer requests we can authenticate. A bad/absent signature
 * (outside the bootstrap window) yields a non-200 — a "webhook failure" that
 * hands the decision to the org's configured failure handling — never a verdict.
 */

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { Config } from "./config.ts";
import { log } from "./logger.ts";
import { evaluate } from "./rules/engine.ts";
import type { RulesetManager } from "./rules/loader.ts";
import { verifySignature } from "./signature.ts";
import { createVerdictStore, type VerdictStore } from "./store.ts";
import type { PromptFrame, Verdict } from "./types.ts";
import { makeReferenceId, sanitizeVerdict } from "./verdict.ts";
import type { Metrics } from "./metrics.ts";
import { createMetrics } from "./metrics.ts";

type HeaderBag = Record<string, string | string[] | undefined>;

export interface Deps {
  config: Config;
  rules: RulesetManager;
  store: VerdictStore;
  metrics?: Metrics;
  now?: () => number; // ms clock, injectable for tests
  genReferenceId?: (prefix: string | undefined) => string | undefined;
}

export interface HandlerResult {
  status: number;
  /** Present on a 200 answer. */
  verdict?: Verdict;
  /** Present on a non-200 (webhook-failure) answer. */
  error?: string;
  /** Internal, for logging. */
  matchedRuleId?: string | null;
}

function headerValue(headers: HeaderBag, name: string): string | undefined {
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === name) {
      const v = headers[key];
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

function secretsFor(config: Config): string[] {
  const secrets: string[] = [];
  if (config.signingSecret) secrets.push(config.signingSecret);
  if (config.signingSecretPrevious) secrets.push(config.signingSecretPrevious);
  return secrets;
}

/**
 * Core evaluation. Verifies the signature, applies forward-compat rules for
 * unknown event types, evaluates the ruleset, and returns a sanitized verdict.
 */
export function evaluateRequest(body: Buffer, headers: HeaderBag, deps: Deps): HandlerResult {
  const { config } = deps;
  const nowMs = deps.now ?? (() => Date.now());
  const genReferenceId = deps.genReferenceId ?? makeReferenceId;

  // 1) Authenticate.
  const secrets = secretsFor(config);
  const sig = verifySignature(
    secrets,
    headers,
    body,
    config.timestampToleranceSeconds,
    Math.floor(nowMs() / 1000),
  );

  if (!sig.ok) {
    if (sig.reason === "unsigned" && config.allowUnsigned) {
      // Bootstrap window: accept the unsigned connection test before the
      // signing secret exists. Turn HEIMDALL_ALLOW_UNSIGNED off once it does.
      log.warn("accepting unsigned request (bootstrap mode)", {
        request_id: headerValue(headers, "webhook-id") ?? null,
      });
    } else {
      log.warn("rejecting request: signature not verified", { reason: sig.reason });
      return { status: 401, error: `signature ${sig.reason}` };
    }
  }

  // 2) Parse.
  let frame: PromptFrame;
  try {
    frame = JSON.parse(body.toString("utf8")) as PromptFrame;
  } catch (e) {
    log.warn("rejecting request: body is not valid JSON", { error: (e as Error).message });
    return { status: 400, error: "invalid json" };
  }
  if (typeof frame !== "object" || frame === null) {
    return { status: 400, error: "invalid frame" };
  }

  const webhookId = headerValue(headers, "webhook-id") ?? frame.request_id;

  // 3) Idempotency: a retry reuses webhook-id; return the same verdict.
  if (webhookId) {
    const cached = deps.store.get(webhookId);
    if (cached) {
      log.debug("returning cached verdict for retry", { request_id: webhookId });
      return { status: 200, verdict: cached };
    }
  }

  // 4) Forward compatibility: an unrecognized event type still needs a verdict.
  //    Allow it (an error status would be a webhook failure and could trip the
  //    circuit breaker); only the "prompt" event is evaluated by rules today.
  if (frame.type !== "prompt") {
    log.info("unrecognized event type; allowing", {
      type: String(frame.type),
      request_id: webhookId ?? null,
    });
    const verdict: Verdict = { action: "allow" };
    if (webhookId) deps.store.set(webhookId, verdict);
    return { status: 200, verdict, matchedRuleId: null };
  }

  // 5) Evaluate the ruleset.
  const decision = evaluate(deps.rules.current(), frame, { genReferenceId });
  const verdict = sanitizeVerdict(decision.verdict);

  if (webhookId) deps.store.set(webhookId, verdict);

  const logFields: Record<string, unknown> = {
    request_id: webhookId ?? null,
    action: verdict.action,
    rule: decision.matchedRuleId,
    reason: decision.reason,
    application: frame.source?.application ?? null,
    model: frame.model ?? null,
    actor: frame.actor?.id ?? null,
  };
  if (verdict.action === "deny") {
    logFields.reference_id = verdict.reference_id ?? null;
    if (config.logMatchSnippet && decision.evidence) logFields.evidence = decision.evidence;
    log.info("verdict: deny", logFields);
  } else {
    log.info("verdict: allow", logFields);
  }

  return { status: 200, verdict, matchedRuleId: decision.matchedRuleId };
}

// ---------------------------------------------------------------------------
// HTTP wiring
// ---------------------------------------------------------------------------

function readBody(req: IncomingMessage, maxBytes: number): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let aborted = false;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        // Stop buffering but keep draining so we can still send a clean 413
        // once the upload finishes, rather than resetting the connection.
        aborted = true;
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(aborted ? null : Buffer.concat(chunks)));
    req.on("error", () => resolve(aborted ? null : Buffer.concat(chunks)));
  });
}

function send(res: ServerResponse, status: number, payload: unknown): void {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(body.length),
  });
  res.end(body);
}

function sendText(res: ServerResponse, status: number, contentType: string, text: string): void {
  const body = Buffer.from(text, "utf8");
  res.writeHead(status, { "Content-Type": contentType, "Content-Length": String(body.length) });
  res.end(body);
}

/** Update metrics from a completed handler result plus its measured latency. */
function record(metrics: Metrics, result: HandlerResult, durationMs: number): void {
  metrics.observeDurationMs(durationMs);
  if (result.verdict) {
    metrics.incRequest(result.verdict.action); // "allow" | "deny"
    metrics.incVerdict(result.verdict.action, result.matchedRuleId ?? null);
  } else if (result.status === 401) {
    metrics.incRequest("rejected");
    const reason = result.error?.startsWith("signature ")
      ? result.error.slice("signature ".length)
      : "unknown";
    metrics.incSignatureFailure(reason);
  } else if (result.status === 413) {
    metrics.incRequest("too_large");
  } else {
    metrics.incRequest("error");
  }
}

export function createHttpServer(deps: Deps) {
  const { config } = deps;
  const metrics = deps.metrics ?? createMetrics();

  return createServer((req, res) => {
    const url = (req.url ?? "/").split("?")[0];

    if (req.method === "GET") {
      // Liveness: the process is up. Readiness: a ruleset is loaded and we can
      // serve verdicts. Neither endpoint is part of the Inference hooks protocol.
      if (url === "/healthz" || url === "/health") {
        send(res, 200, { status: "ok" });
        return;
      }
      if (url === "/readyz") {
        const ready = deps.rules.raw().rules !== undefined;
        send(res, ready ? 200 : 503, {
          status: ready ? "ready" : "not_ready",
          rules: deps.rules.raw().rules.length,
        });
        return;
      }
      if (url === "/metrics") {
        sendText(res, 200, "text/plain; version=0.0.4", metrics.render());
        return;
      }
      send(res, 404, { error: "not found" });
      return;
    }

    if (req.method !== "POST") {
      send(res, 405, { error: "method not allowed" });
      return;
    }

    const start = performance.now();
    readBody(req, config.maxBodyBytes)
      .then((body) => {
        let result: HandlerResult;
        if (body === null) {
          log.warn("rejecting request: body exceeds max size", { maxBytes: config.maxBodyBytes });
          result = { status: 413, error: "payload too large" };
        } else {
          result = evaluateRequest(body, req.headers, deps);
        }
        record(metrics, result, performance.now() - start);
        if (res.headersSent) return;
        if (result.verdict) send(res, result.status, result.verdict);
        else send(res, result.status, { error: result.error ?? "error" });
      })
      .catch((e) => {
        log.error("unhandled error while handling request", { error: (e as Error).message });
        record(metrics, { status: 500, error: "internal error" }, performance.now() - start);
        if (!res.headersSent) send(res, 500, { error: "internal error" });
      });
  });
}

export interface RunningServer {
  close(): Promise<void>;
  port: number;
}

export function startServer(deps: Deps): Promise<RunningServer> {
  const server = createHttpServer(deps);
  // Keep connections warm: Anthropic reuses the connection between verdicts.
  server.keepAliveTimeout = 60_000;
  server.headersTimeout = 65_000;

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(deps.config.port, deps.config.host, () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : deps.config.port;
      log.info("Heimdall Bifrost listening", { host: deps.config.host, port });
      resolve({
        port,
        close: () =>
          new Promise<void>((res, rej) => server.close((err) => (err ? rej(err) : res()))),
      });
    });
  });
}

/** Convenience for tests / embedding: build a store + deps from config+rules. */
export function makeDeps(config: Config, rules: RulesetManager, extra: Partial<Deps> = {}): Deps {
  return {
    config,
    rules,
    store: extra.store ?? createVerdictStore(),
    metrics: extra.metrics ?? createMetrics(),
    ...(extra.now ? { now: extra.now } : {}),
    ...(extra.genReferenceId ? { genReferenceId: extra.genReferenceId } : {}),
  };
}
