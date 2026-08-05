# Heimdall Bifrost

[![CI](https://github.com/anezhari/heimdall-bifrost/actions/workflows/ci.yml/badge.svg)](https://github.com/anezhari/heimdall-bifrost/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22.6-brightgreen.svg)](package.json)
[![Runtime deps](https://img.shields.io/badge/runtime%20deps-0-success.svg)](package.json)

> *Heimdall guards the Bifrost — the bridge to the realm of the gods. Nothing crosses without his watch.*

**Heimdall Bifrost** is an [Anthropic Inference Hooks](https://platform.claude.com/docs/en/manage-claude/inference-hooks) **AI security server** for a **Claude Enterprise** organization. Anthropic sends every governed prompt to this server *before inference runs*; Heimdall evaluates the conversation transcript against a set of rules defined in a JSON file and returns an **allow** or **deny** verdict. A denied request never reaches the model.

Because the hook runs on Anthropic's servers — after the request leaves the client, before the model runs — one deployment governs **claude.ai, Cowork, and Claude Code** across web, desktop, and CLI, with nothing to install on user devices.

- **Zero runtime dependencies.** Only Node's standard library (`node:http`, `node:crypto`). For a guard on the critical path, a minimal supply chain is a feature.
- **Rules live in JSON.** Edit [`config/rules.json`](config/rules.json) — hot-reloaded on save, no restart. Schema: [`config/rules.schema.json`](config/rules.schema.json).
- **Standard Webhooks signature verification** with dual-secret rotation support.
- **Fail-safe posture.** Requests that can't be authenticated get a non-200 (a "webhook failure"), handing the decision to your org's configured failure handling — never a silent allow.

---

## How it fits the protocol

```
  ┌────────────┐   signed POST (transcript)    ┌──────────────────┐
  │  Anthropic │ ────────────────────────────► │ Heimdall Bifrost │
  │ (governed  │                               │  (this server)   │
  │  surfaces) │ ◄──────────────────────────── │                  │
  └────────────┘   {"action":"allow"|"deny"}   └──────────────────┘
                         within the verdict timeout
```

1. A user submits a prompt on a governed surface.
2. Anthropic POSTs the transcript to your configured endpoint, signed per [Standard Webhooks](https://www.standardwebhooks.com/).
3. Heimdall verifies the signature, evaluates the ruleset, and replies with a verdict within the timeout (5 s default).
4. `allow` → inference proceeds. `deny` → the user sees your `deny_reason` plus your admin's standing message, and the denial is recorded in the Activity Feed.

Heimdall receives what the user sees — transcript text, tool calls/results, and extracted attachment **text** — never raw file/image bytes, system prompts, or Anthropic-internal context.

---

## Quick start (local)

Requires **Node.js ≥ 22.6** (uses native TypeScript execution; developed on Node 24).

```bash
npm install
cp .env.example .env        # then edit; at minimum set HEIMDALL_SIGNING_SECRET
npm run dev                 # runs src/index.ts directly, watch mode
```

Send it a signed sample request (in another terminal):

```bash
HEIMDALL_SIGNING_SECRET=whsec_yourSecret \
  node scripts/sign-request.ts --url http://localhost:8000 --file examples/sample-frame.json
```

Try a deny by putting a card number or `Project Ragnarok` in the frame's text.

### Production build

```bash
npm run build      # tsc -> dist/
npm start          # node dist/index.js
```

### Tests / typecheck

```bash
npm test           # node --test, zero deps
npm run typecheck  # tsc, whole project
```

### Docker

A multi-stage [`Dockerfile`](Dockerfile) builds a tiny runtime image (no `node_modules` — the server has no runtime deps) that runs as a non-root user with a built-in health check.

```bash
docker build -t heimdall-bifrost .
docker run --rm -p 8000:8000 \
  -e HEIMDALL_SIGNING_SECRET=whsec_yourSecret \
  -v "$(pwd)/config/rules.json:/app/config/rules.json:ro" \
  heimdall-bifrost
```

Mount your own ruleset read-only as shown; edits on the host are hot-reloaded inside the container.

---

## Configuration

All configuration is via environment variables (or a local `.env`, loaded automatically). See [`.env.example`](.env.example) for the annotated list. The essentials:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` / `HOST` | `8000` / `0.0.0.0` | Where to listen. Put TLS termination in front — Anthropic reaches you on public `:443`. |
| `HEIMDALL_SIGNING_SECRET` | — | The `whsec_…` secret your Claude Enterprise admin generated. |
| `HEIMDALL_SIGNING_SECRET_PREVIOUS` | — | The old secret during a rotation (both accepted for ~1 min after cutover). |
| `HEIMDALL_ALLOW_UNSIGNED` | `false` | **Bootstrap only.** Accept the unsigned connection test sent *before* your org's first save. Turn off once a secret exists. |
| `HEIMDALL_RULES_FILE` | `./config/rules.json` | Path to the ruleset (hot-reloaded). |
| `HEIMDALL_MAX_BODY_BYTES` | `10485760` | Body ceiling. Anthropic sends transcripts up to 10 MB, so don't lower this. |

---

## Writing rules

The ruleset is a JSON object with a `rules` array. Rules are evaluated **top to bottom; the first rule that fires decides the outcome.** An `allow` rule short-circuits (an exception/override); a `deny` rule blocks. If no rule fires, `defaultAction` applies.

```jsonc
{
  "version": 1,
  "defaultAction": "allow",                 // verdict when nothing matches
  "defaultDenyReason": "Blocked by policy.",
  "scan": {                                  // what to read, globally
    "roles": ["user", "assistant"],
    "includeText": true,
    "includeToolUse": true,
    "includeToolResults": true,
    "includeAttachments": true
  },
  "rules": [
    {
      "id": "allow-security-team",           // an allow override, evaluated first
      "action": "allow",
      "when": { "actorEmailDomains": ["security.example.com"] }
    },
    {
      "id": "deny-credit-card",
      "action": "deny",
      "denyReason": "This prompt appears to contain payment card data…",
      "referenceIdPrefix": "pci",            // shows up (with a random suffix) in the Activity Feed
      "match": {
        "mode": "any",                       // any | all
        "patterns": [{ "type": "builtin", "detector": "credit_card" }]
      }
    }
  ]
}
```

### `when` — gating filters (all specified must match)

| Field | Matches |
| --- | --- |
| `applications` | `source.application`, e.g. `claude-ai`, `claude-code` |
| `models` | model id; a trailing `*` is a prefix wildcard (`claude-opus-*`) |
| `actorEmails` / `actorEmailDomains` | the actor's email / its domain |
| `roles` | restricts which message roles this rule *scans* |

A rule with `when` and **no** `match` fires on the gating filters alone — handy for actor- or app-based allow/deny.

### `match.patterns` — content matchers

| `type` | Fields | Notes |
| --- | --- | --- |
| `keyword` | `values[]`, `caseSensitive?`, `wholeWord?` | substring (or whole-word) match |
| `regex` | `pattern`, `flags?` | JS regex; validated at load |
| `builtin` | `detector` | precision-tuned detectors (below) |

**Built-in detectors:** `credit_card` (Luhn-validated), `us_ssn`, `aws_access_key`, `private_key_block`, `generic_api_key`, `email_address`, `ipv4`.

A malformed ruleset is rejected with a precise error. On **hot reload**, a bad edit is logged and the previous known-good ruleset is kept, so a typo never silently disables enforcement.

---

## Deploying for real

1. **Host it on public HTTPS.** Anthropic requires a publicly routable `https://` URL on `:443` with a CA-valid cert and no redirects. Terminate TLS in a reverse proxy (nginx/Caddy/ALB) or a tunnel and forward to this server. Raise any upstream body limit to **10 MB** (nginx `client_max_body_size 10m;`). Ready-to-adapt configs are in [`deploy/nginx.conf`](deploy/nginx.conf) and [`deploy/Caddyfile`](deploy/Caddyfile).
2. **Allowlist Anthropic egress** `160.79.106.0/24` — but treat signature verification, not IP, as the trust boundary.
3. **Configure the hook** in claude.ai (needs `organization:manage`): set the endpoint, generate the signing secret, and put it in `HEIMDALL_SIGNING_SECRET`. See [Configure Inference hooks](https://platform.claude.com/docs/en/manage-claude/inference-hooks-configuration).
4. **Roll out safely.** Use Anthropic's shadow mode / rollout percentage / role exclusions to observe before enforcing. Keep verdicts fast — the round trip is added to every governed request.

### Operational endpoints

None of these are part of the Inference hooks protocol; keep them off the public surface (the sample proxy configs return 404 for them).

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | Liveness — the process is up. |
| `GET /readyz` | Readiness — a ruleset is loaded and verdicts can be served (`503` otherwise). |
| `GET /metrics` | Prometheus metrics: request/verdict counters (by action and rule), signature-failure counters (by reason), and a verdict-latency histogram. |

### Operational notes baked in

- **Idempotency:** retries reuse `webhook-id`; the verdict is cached and returned unchanged.
- **Forward compatibility:** unknown block types/fields are skipped; an unrecognized top-level event `type` is **allowed** (never errored, so it can't trip the circuit breaker).
- **Verdict hygiene:** `deny_reason` truncated to 500 chars; `reference_id` sanitized to `[A-Za-z0-9._:/-]`, max 50, carrying no content or PII.

---

## Project layout

```
config/
  rules.json          # your ruleset (edit this)
  rules.schema.json   # JSON Schema for editor validation
src/
  index.ts            # entrypoint: load config + rules, start server
  config.ts           # env-driven configuration
  server.ts           # HTTP path + pure evaluateRequest() core
  signature.ts        # Standard Webhooks HMAC verification (+ rotation)
  verdict.ts          # verdict sanitization / reference-id minting
  store.ts            # webhook-id idempotency cache
  metrics.ts          # Prometheus metrics registry (/metrics)
  logger.ts           # structured JSON logs
  rules/
    loader.ts         # load, validate, hot-reload the ruleset
    engine.ts         # compile + evaluate rules -> decision
    detectors.ts      # built-in content detectors
    extract.ts        # pull scannable text from a prompt frame
test/                 # node:test suite (config, signature, detectors, extract,
                      #   verdict, store, metrics, loader, engine, server e2e)
scripts/sign-request.ts   # dev client: sign a frame and POST it
deploy/               # reverse-proxy examples (nginx.conf, Caddyfile)
examples/sample-frame.json
```

## License

[Apache License 2.0](LICENSE) © 2026 Anis Nezhari. See [`NOTICE`](NOTICE) for attribution and trademark notes.
