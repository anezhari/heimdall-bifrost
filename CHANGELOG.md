# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- CI: a `docker` job that builds the image and smoke-tests the running container (signed allow + deny verdicts and `/metrics`), so base-image bumps are covered.

## [0.1.0] - 2026-08-06

Initial release of Heimdall Bifrost — an Anthropic Inference Hooks AI security
server for Claude Enterprise organizations.

### Added

**Core**

- HTTPS server (behind TLS termination) implementing the Inference hooks prompt
  frame: verifies the request, evaluates the transcript, and returns an
  allow/deny verdict. Zero runtime dependencies (Node standard library only).
- Standard Webhooks signature verification with dual-secret rotation and a
  bootstrap (unsigned) mode for the pre-secret connection test.
- `webhook-id` idempotency cache, 10 MB body handling, and forward-compatible
  handling of unknown content blocks and event types (unknown types are allowed
  so they can't trip the circuit breaker).
- Verdict sanitization: `deny_reason` truncation and `reference_id`
  normalization carrying no content or PII.

**Rules**

- JSON ruleset engine with `keyword`, `regex`, and `builtin` detector patterns;
  `when` gating on application, model (wildcards), actor email/domain, and role;
  `any`/`all` match modes; first-match-wins evaluation with a configurable
  default action. Hot reload with last-known-good retention.
- Built-in detectors: `credit_card` (Luhn), `us_ssn`, `aws_access_key`,
  `private_key_block`, `generic_api_key`, `email_address`, `ipv4`.
- JSON Schema for the ruleset (`config/rules.schema.json`).

**Observability & operations**

- `GET /metrics` (Prometheus) with request/verdict/signature-failure counters
  and a verdict-latency histogram.
- `GET /healthz` (liveness) and `GET /readyz` (readiness — ruleset loaded).
- Multi-stage `Dockerfile` (non-root, no runtime `node_modules`, fetch-based
  health check) and `.dockerignore`.
- Reverse-proxy examples under `deploy/` (`nginx.conf`, `Caddyfile`).
- Structured JSON logging that never emits transcript content (deny evidence is
  redacted).

**Project & tooling**

- `node:test` suite (config, signature, detectors, extract, verdict, store,
  metrics, loader, engine, and HTTP end-to-end) and a request-signing dev CLI.
- GitHub Actions CI (typecheck, lint, format, build, test) on Node 22.x and
  24.x, plus a coverage run on Node 24.
- ESLint (flat config) + Prettier + EditorConfig; SPDX license headers.
- Community health files: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`,
  issue/PR templates, `CODEOWNERS`, and Dependabot config.

[Unreleased]: https://github.com/anezhari/heimdall-bifrost/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/anezhari/heimdall-bifrost/releases/tag/v0.1.0
