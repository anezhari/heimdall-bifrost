# Security Policy

Heimdall Bifrost sits on the inference path of a Claude Enterprise organization and makes allow/deny decisions about prompts. A defect here can silently weaken enforcement, so we take security reports seriously.

## Supported versions

This project is pre-1.0 and under active development. Security fixes are applied to the latest `main` and the most recent released tag.

| Version | Supported |
| ------- | --------- |
| `main` / latest `0.x` | ✅ |
| older `0.x` tags | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for a security vulnerability.**

Report privately through either channel:

1. **GitHub Security Advisories (preferred).** On the repository, go to **Security → Advisories → Report a vulnerability**. This opens a private thread with the maintainer.
2. **Email.** `anezhari@leyton.com` with a subject starting `[SECURITY] heimdall-bifrost`.

Please include:

- a description of the issue and its impact (e.g. a way to bypass a deny verdict, forge a signature, or crash the server into a fail-open state);
- steps to reproduce or a proof of concept;
- affected version / commit;
- any suggested remediation.

## What to expect

- **Acknowledgement** within 3 business days.
- An initial assessment and severity classification within 7 business days.
- Coordinated disclosure: we will agree on a timeline with you and credit you in the advisory unless you prefer to remain anonymous.

## Scope

In scope:

- Signature verification bypass (accepting a forged or unsigned request as authentic).
- Rule-evaluation flaws that cause a prompt to be allowed when a rule should deny it (or vice-versa in a way that leaks policy).
- Denial-of-service against the server that would trip the org's fail-open handling.
- Leakage of transcript content or secrets into logs or responses.

Out of scope:

- Findings that require a misconfiguration explicitly warned against in the README (e.g. running with `HEIMDALL_ALLOW_UNSIGNED=true` in production).
- Vulnerabilities in Anthropic's platform itself — report those to Anthropic.
- Social engineering, physical attacks, or issues in downstream deployments (reverse proxy, TLS termination) outside this codebase.

## Hardening notes for operators

- Always verify signatures in production: set `HEIMDALL_SIGNING_SECRET` and keep `HEIMDALL_ALLOW_UNSIGNED=false`.
- Terminate TLS in front of the server and restrict inbound traffic to Anthropic's egress range (`160.79.106.0/24`) — but treat signature verification, not IP allowlisting, as the trust boundary.
- Keep the ruleset file readable only by the service account; a permissive rule is an availability and confidentiality risk.
