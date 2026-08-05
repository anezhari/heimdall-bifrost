# Contributing to Heimdall Bifrost

Thanks for your interest in improving Heimdall Bifrost. This is a security-critical service that decides whether prompts reach the model, so contributions are held to a high bar for correctness and clarity.

## Ground rules

- **Keep the runtime dependency-free.** The server must depend only on the Node standard library. Tooling (lint, format, types, tests) may use `devDependencies`, but nothing may be added to `dependencies`.
- **Every change ships with tests.** Bug fixes come with a regression test; features come with coverage of the new behavior.
- **Never log or return transcript content.** Deny evidence is redacted; keep it that way.

## Development setup

Requires **Node.js ≥ 22.6**.

```bash
npm install
npm run dev        # run the server (watch mode)
```

### The checks CI runs

Please make sure all of these pass before opening a PR — they are exactly what CI enforces:

```bash
npm run typecheck    # tsc, whole project
npm run lint         # eslint
npm run format:check # prettier
npm test             # node:test suite
```

Auto-fixers:

```bash
npm run lint:fix
npm run format
```

## Making a change

1. Fork and branch from `main` (e.g. `fix/signature-tolerance`, `feat/iban-detector`).
2. Make the change, with tests.
3. Run the checks above.
4. Add a `CHANGELOG.md` entry under `## [Unreleased]`.
5. Open a PR using the template; describe the behavior change and its security impact.

## Adding a built-in detector

Detectors live in [`src/rules/detectors.ts`](src/rules/detectors.ts). A detector is a `(haystack: string) => string | null` that returns the first match (for redacted evidence) or `null`.

- Favor **precision over recall**: a false positive blocks a real user. Validate where possible (e.g. Luhn for cards, structural checks for IDs).
- Add the detector name to the `BuiltinDetector` union in [`src/types.ts`](src/types.ts), the `DETECTORS` map, the loader's `VALID_DETECTORS` set, and the JSON schema `enum` in [`config/rules.schema.json`](config/rules.schema.json).
- Add tests in [`test/detectors.test.ts`](test/detectors.test.ts) covering both true and false positives.

## Source headers

New source files start with:

```ts
// SPDX-License-Identifier: Apache-2.0
```

## Reporting security issues

Do **not** open a public issue for a vulnerability. Follow [`SECURITY.md`](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
