# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Observability: `GET /metrics` (Prometheus) with request/verdict/signature-failure counters and a verdict-latency histogram; `GET /readyz` readiness probe alongside `GET /healthz`.
- Reverse-proxy examples under `deploy/` (`nginx.conf`, `Caddyfile`).
- Dependabot config for npm, GitHub Actions, and Docker.
- CI: coverage run (`test:coverage`) on Node 24.
- Project tooling: ESLint (flat config) + Prettier + EditorConfig, and `lint`/`format`/`test:coverage` npm scripts.
- SPDX license headers across all source files.
- Community health files: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates, and `CODEOWNERS`.
- GitHub Actions CI (typecheck, lint, format, build, test) on Node 22.x and 24.x.
- Multi-stage `Dockerfile` (non-root, no runtime `node_modules`, fetch-based health check) and `.dockerignore`.
- `SECURITY.md` disclosure policy.

### Changed

- `GET /healthz` now reports liveness only; the ruleset count moved to `GET /readyz`.

## [0.1.0] - 2026-08-05

### Added

- Initial release of Heimdall Bifrost, an Anthropic Inference Hooks AI security server.
- Standard Webhooks signature verification with dual-secret rotation and a bootstrap (unsigned) mode.
- JSON ruleset engine with keyword, regex, and built-in detector patterns; `when` gating on application, model (wildcards), actor email/domain, and role; `any`/`all` match modes; hot reload with last-known-good retention.
- Built-in detectors: `credit_card` (Luhn), `us_ssn`, `aws_access_key`, `private_key_block`, `generic_api_key`, `email_address`, `ipv4`.
- Verdict sanitization (`deny_reason` truncation, `reference_id` normalization), `webhook-id` idempotency cache, 10 MB body handling, and forward-compatible handling of unknown blocks/event types.
- `node:test` suite and a request-signing dev CLI.

[Unreleased]: https://github.com/anezhari/heimdall-bifrost/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/anezhari/heimdall-bifrost/releases/tag/v0.1.0
